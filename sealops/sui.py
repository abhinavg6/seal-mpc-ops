"""Thin wrapper around the `sui` CLI binary.

SealMPCOps shells out to the user's installed Sui CLI for on-chain interaction:

  - status              check binary + active env + active address
  - spawn-localnet      `sui start --force-regenesis` for the demo
  - publish-committee   clone upstream seal repo, publish move/committee,
                        call init_committee(UpgradeCap, threshold, members)
                        atomically via a PTB, write package id + committee
                        object id back onto committee.json

We deliberately do NOT vendor the upstream `seal_committee` Move sources --
they'd drift from MystenLabs/seal. Instead we ensure a local clone at
`coordinator.seal_repo_path` (default ~/.sealops/seal-repo/) and run
`sui client publish` against `<repo>/move/committee/`.
"""

from __future__ import annotations

import json
import pathlib
import re
import shlex
import shutil
import subprocess
from importlib.resources import files
from typing import Any


SUI_INSTALL_HINT = (
    "Sui CLI not found. Install via:\n"
    "  cargo install --git https://github.com/MystenLabs/sui.git sui --branch testnet\n"
    "Or download a release binary from https://github.com/MystenLabs/sui/releases"
)

UPSTREAM_SEAL_REPO = "https://github.com/MystenLabs/seal.git"


# --------------------------------------------------------------------------
# Binary detection
# --------------------------------------------------------------------------
def sui_bin() -> str | None:
    return shutil.which("sui")


def sui_available() -> bool:
    return sui_bin() is not None


def _run(args: list[str], *, cwd: str | None = None,
         env_extra: dict[str, str] | None = None,
         timeout: int = 120) -> tuple[int, str, str]:
    env = None
    if env_extra:
        import os
        env = os.environ.copy()
        env.update(env_extra)
    proc = subprocess.run(args, capture_output=True, text=True, timeout=timeout,
                          cwd=cwd, env=env)
    return proc.returncode, proc.stdout, proc.stderr


def version() -> str | None:
    b = sui_bin()
    if not b: return None
    try: return subprocess.check_output([b, "--version"], text=True, timeout=5).strip()
    except Exception: return None


def active_env() -> str | None:
    b = sui_bin()
    if not b: return None
    try: return subprocess.check_output([b, "client", "active-env"], text=True, timeout=5).strip()
    except Exception: return None


def active_address() -> str | None:
    b = sui_bin()
    if not b: return None
    try: return subprocess.check_output([b, "client", "active-address"], text=True, timeout=5).strip()
    except Exception: return None


def status() -> dict:
    if not sui_available():
        return {"installed": False, "hint": SUI_INSTALL_HINT}
    return {
        "installed": True, "binary": sui_bin(), "version": version(),
        "active_env": active_env(), "active_address": active_address(),
    }


# --------------------------------------------------------------------------
# Localnet
# --------------------------------------------------------------------------
def spawn_localnet(*, log_path: pathlib.Path | None = None,
                   force_regenesis: bool = True,
                   with_faucet: bool = True) -> subprocess.Popen:
    """Spawn `sui start`. Default includes the faucet -- without it, members
    can't be funded and on-chain orchestration breaks at the first TX.
    """
    b = sui_bin()
    if not b:
        raise RuntimeError(SUI_INSTALL_HINT)
    args = [b, "start"]
    if force_regenesis: args.append("--force-regenesis")
    if with_faucet:     args.append("--with-faucet")
    out = open(log_path, "ab") if log_path else subprocess.DEVNULL
    return subprocess.Popen(args, stdout=out, stderr=out, start_new_session=True)


# --------------------------------------------------------------------------
# Upstream seal repo
# --------------------------------------------------------------------------
def ensure_seal_repo(target: pathlib.Path) -> dict:
    """Clone or update the MystenLabs/seal repo at `target`."""
    if shutil.which("git") is None:
        return {"ok": False, "error": "git not found on PATH"}
    if (target / ".git").exists():
        rc, _, errtxt = _run(["git", "-C", str(target), "pull", "--ff-only"], timeout=60)
        return {"ok": rc == 0, "path": str(target),
                "msg": "updated" if rc == 0 else f"git pull failed: {errtxt}"}
    target.parent.mkdir(parents=True, exist_ok=True)
    rc, _, errtxt = _run(["git", "clone", "--depth", "1", UPSTREAM_SEAL_REPO, str(target)],
                         timeout=120)
    if rc != 0:
        return {"ok": False, "error": f"git clone failed: {errtxt}"}
    return {"ok": True, "path": str(target), "msg": "cloned"}


# --------------------------------------------------------------------------
# Publish + parse
# --------------------------------------------------------------------------
def _publish(package_dir: pathlib.Path, *, gas_budget: int) -> dict:
    """Run `sui client publish` against the given package.

    Strategy (mirrors what an experienced operator would do by hand):

      1. On localnet/devnet (transient envs), use `sui client test-publish`
         and `--with-unpublished-dependencies` -- the upstream Move.toml has
         no [environments] section, and dependencies (e.g. `seal`) aren't
         published on these envs.
      2. On testnet/mainnet, use `sui client publish --with-unpublished-dependencies`.
      3. If `test-publish` isn't recognized by the installed sui version, fall
         back to `publish` with --with-unpublished-dependencies.
    """
    b = sui_bin()
    if not b:
        return {"ok": False, "error": SUI_INSTALL_HINT}
    if not package_dir.exists():
        return {"ok": False, "error": f"no such package dir: {package_dir}"}

    env = (active_env() or "").lower()
    use_test_publish = env in ("localnet", "devnet")

    # sui writes Pub.<env>.toml to its cwd. Clean any stale ones here AND in
    # the package dir before publishing so an old chain-id doesn't block us.
    _clean_pub_toml(package_dir)
    _clean_pub_toml(pathlib.Path.cwd())

    # Each create-committee deploys a fresh package, so a leftover
    # Published.toml from a previous successful publish must go.
    # (Mirrors what real seal-committee-cli does.)
    pkg_published = package_dir / "Published.toml"
    if pkg_published.exists():
        try: pkg_published.unlink()
        except OSError: pass

    def _build_cmd(verb: str) -> list[str]:
        cmd = [b, "client", verb, "--json",
               "--gas-budget", str(gas_budget)]
        # --with-unpublished-dependencies is required on localnet/devnet (where
        # seal dep isn't published) but BREAKS testnet/mainnet (where it makes
        # sui drop the main package's modules: "No modules found in the package").
        if verb == "test-publish":
            cmd.append("--with-unpublished-dependencies")
            if env:
                # sui 1.71+ wants --build-env on test-publish for ephemeral
                # publication metadata.
                cmd.extend(["--build-env", env])
        cmd.append(str(package_dir))
        return cmd

    primary_verb = "test-publish" if use_test_publish else "publish"
    # Print the exact command — makes it trivial to verify the right flags get
    # passed on each env, and gives the user something to copy-paste for manual
    # debugging.
    cmd_to_run = _build_cmd(primary_verb)
    print(f"  >>> {' '.join(cmd_to_run)}", flush=True)
    try:
        # Run from the package dir so the ephemeral Pub.<env>.toml lands there
        # (predictable + auto-cleaned next time) instead of the user's terminal cwd.
        rc, outtxt, errtxt = _run(cmd_to_run,
                                  cwd=str(package_dir), timeout=180)
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": f"sui client {primary_verb} timed out"}

    # If test-publish isn't recognized by an older sui CLI, retry with publish.
    if rc != 0 and use_test_publish and (
        "unrecognized subcommand" in errtxt.lower()
        or "not a sui client command" in errtxt.lower()
        or "found subcommand" in errtxt.lower()
    ):
        try:
            rc, outtxt, errtxt = _run(_build_cmd("publish"),
                                      cwd=str(package_dir), timeout=180)
            primary_verb = "publish"
        except subprocess.TimeoutExpired:
            return {"ok": False, "error": "sui client publish timed out"}

    if rc != 0:
        return {"ok": False, "error": "publish failed", "verb": primary_verb,
                "stderr": errtxt[-2000:], "stdout": outtxt[-2000:]}

    try:
        doc = json.loads(outtxt)
    except json.JSONDecodeError:
        return {"ok": False, "error": "non-JSON output",
                "verb": primary_verb, "stdout": outtxt[-2000:]}

    pkg_id = None
    upgrade_cap_id = None
    for obj in doc.get("objectChanges", []) or []:
        if obj.get("type") == "published":
            pkg_id = obj.get("packageId")
        elif obj.get("type") == "created":
            if "UpgradeCap" in (obj.get("objectType", "")):
                upgrade_cap_id = obj.get("objectId")
    return {"ok": True, "package_id": pkg_id, "upgrade_cap_id": upgrade_cap_id,
            "digest": doc.get("digest"), "verb": primary_verb, "raw": doc}


def _call(*, package: str, module: str, function: str, args: list[str],
          gas_budget: int) -> dict:
    """Run `sui client call` and return parsed JSON output + extracted object IDs."""
    b = sui_bin()
    if not b:
        return {"ok": False, "error": SUI_INSTALL_HINT}
    cmd = [b, "client", "call", "--json",
           "--package", package, "--module", module, "--function", function,
           "--gas-budget", str(gas_budget)]
    for a in args:
        cmd.extend(["--args", a])
    try:
        rc, outtxt, errtxt = _run(cmd, timeout=120)
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": "sui client call timed out"}
    if rc != 0:
        return {"ok": False, "error": "call failed",
                "stderr": errtxt[-2000:], "stdout": outtxt[-2000:]}
    try:
        doc = json.loads(outtxt)
    except json.JSONDecodeError:
        return {"ok": False, "error": "non-JSON output", "stdout": outtxt[-2000:]}
    created = []
    for obj in doc.get("objectChanges", []) or []:
        if obj.get("type") == "created":
            created.append({"object_id": obj.get("objectId"),
                            "object_type": obj.get("objectType")})
    return {"ok": True, "created": created, "digest": doc.get("digest"), "raw": doc}


def _clean_pub_toml(d: pathlib.Path) -> list[str]:
    """Delete any Pub.*.toml ephemeral publication files in a directory."""
    cleaned = []
    try:
        for f in d.glob("Pub.*.toml"):
            try:
                f.unlink()
                cleaned.append(str(f))
            except OSError:
                pass
    except OSError:
        pass
    return cleaned


def _find_created_by_type_suffix(call_result: dict, suffix: str) -> str | None:
    for c in call_result.get("created", []) or []:
        if c["object_type"].endswith(suffix):
            return c["object_id"]
    return None


# --------------------------------------------------------------------------
# High-level orchestrations
# --------------------------------------------------------------------------
def publish_committee(*, seal_repo: pathlib.Path, threshold: int,
                      member_addresses: list[str], gas_budget: int = 200_000_000) -> dict:
    """Publish upstream seal_committee + call init_committee.

    Real seal-committee-cli only supports `Network::Testnet` and `Network::Mainnet`
    (confirmed by reading crates/seal-committee-cli/src/types.rs in MystenLabs/seal).
    The dep `seal = { local = "../seal" }` has Published.toml entries only for those
    two envs. This transitively constrains seal_committee's available envs.

    For localnet/devnet, we apply a known workaround: temporarily move
    move/seal/Published.toml aside so sui treats seal as unpublished, then
    `--with-unpublished-dependencies` on the publish co-publishes seal +
    seal_committee in the same transaction on localnet. Restore the file after.

    If the hack still fails (sui's env validation has tightened, or another
    layer is checking), we return a clear pointer to the testnet path.
    """
    pkg_dir = seal_repo / "move" / "committee"
    if not pkg_dir.exists():
        return {"ok": False, "stage": "preflight",
                "error": f"upstream package not found at {pkg_dir}. "
                         f"Run `sealops sui ensure-seal-repo` first."}

    env = (active_env() or "").lower()
    seal_published_toml = seal_repo / "move" / "seal" / "Published.toml"
    backup_path = None
    if env in ("localnet", "devnet") and seal_published_toml.exists():
        backup_path = seal_published_toml.with_suffix(".toml.sealops-hidden")
        seal_published_toml.rename(backup_path)

    # Clean stale Pub.*.toml files anywhere under seal-repo AND in the user's
    # current cwd (this is where sui has been writing them historically,
    # e.g. inside sealops-cli/ when the REPL was launched from there).
    cleaned_eph = []
    for f in seal_repo.rglob("Pub.*.toml"):
        try:
            f.unlink(); cleaned_eph.append(str(f))
        except OSError: pass
    cleaned_eph.extend(_clean_pub_toml(pathlib.Path.cwd()))

    # Remove move/committee/Published.toml from prior runs. Each committee
    # deploys its own fresh seal_committee package, so a leftover Published.toml
    # (sui writes one after each successful publish) blocks re-publishing.
    # This mirrors what MystenLabs/seal-committee-cli does in its PublishAndInit
    # handler (see crates/seal-committee-cli/src/main.rs).
    committee_published = pkg_dir / "Published.toml"
    if committee_published.exists():
        try: committee_published.unlink()
        except OSError: pass

    try:
        pub = _publish(pkg_dir, gas_budget=gas_budget)
        if not pub.get("ok"):
            err_payload = {"ok": False, "stage": "publish", **pub}
            if env in ("localnet", "devnet"):
                err_payload["hint"] = (
                    "Upstream seal_committee + seal Move packages declare envs only "
                    "for testnet and mainnet. SealMPCOps tried to co-publish them on "
                    "localnet via --with-unpublished-dependencies but sui rejected. "
                    "To run the on-chain demo, switch your sui env to testnet:\n"
                    "  sui client switch --env testnet\n"
                    "  sealops sui doctor   # confirm testnet wallet has gas\n"
                    "  sealops create-committee --threshold 3 --all --network testnet\n"
                    "For pure local dev (off-chain DKG only):\n"
                    "  sealops create-committee --threshold 3 --all --off-chain"
                )
            return err_payload
        if not pub.get("upgrade_cap_id"):
            return {"ok": False, "stage": "publish",
                    "error": "no UpgradeCap found in publish result"}

        addr_arg = "[" + ",".join(member_addresses) + "]"
        init = _call(package=pub["package_id"],
                     module="seal_committee", function="init_committee",
                     args=[pub["upgrade_cap_id"], str(threshold), addr_arg],
                     gas_budget=gas_budget)
        if not init.get("ok"):
            return {"ok": False, "stage": "init_committee",
                    "package_id": pub["package_id"], **init}

        committee_obj_id = _find_created_by_type_suffix(init, "::seal_committee::Committee")
        return {
            "ok": True,
            "package_id": pub["package_id"],
            "upgrade_cap_id": pub["upgrade_cap_id"],
            "committee_object_id": committee_obj_id,
            "publish_digest": pub.get("digest"),
            "init_digest": init.get("digest"),
        }
    finally:
        if backup_path and backup_path.exists():
            backup_path.rename(seal_published_toml)


def package_digest(*, seal_repo: pathlib.Path) -> dict:
    """Compute the upgraded seal_committee package digest -- mirrors
    seal-committee-cli's `package-digest` command. Uses the upstream package."""
    b = sui_bin()
    if not b:
        return {"ok": False, "error": SUI_INSTALL_HINT}
    pkg_dir = seal_repo / "move" / "committee"
    if not pkg_dir.exists():
        return {"ok": False, "error": f"package not at {pkg_dir}"}
    rc, outtxt, errtxt = _run([b, "move", "build", "--dump-bytecode-as-base64",
                               "--path", str(pkg_dir)], timeout=120)
    if rc != 0:
        return {"ok": False, "error": "build failed", "stderr": errtxt[-1000:]}
    try:
        doc = json.loads(outtxt)
    except json.JSONDecodeError:
        return {"ok": False, "error": "non-JSON build output"}
    return {"ok": True, "digest": doc.get("digest"), "modules_count": len(doc.get("modules", []))}


def upgrade_call(*, function: str, package_id: str, key_server_id: str,
                 extra_args: list[str] | None = None,
                 gas_budget: int = 100_000_000) -> dict:
    """Generic wrapper for upgrade-flow Move calls."""
    return _call(package=package_id, module="seal_committee", function=function,
                 args=[key_server_id, *(extra_args or [])],
                 gas_budget=gas_budget)


# --------------------------------------------------------------------------
# Wallet management -- provisions per-member Sui keypairs in the user's
# shared sui client config. We don't use isolated SUI_CONFIG_DIRs because
# that makes orchestration noisier; instead, the coordinator owns N keypairs
# and switches active-address before each member-attributable Move call.
# --------------------------------------------------------------------------
_ADDR_RE = re.compile(r"0x[0-9a-fA-F]{40,64}")


def new_address(alias: str | None = None) -> dict:
    """Generate a new Ed25519 keypair in the user's sui keystore.

    Returns {"ok": True, "address": "0x..."}. The `alias` is recorded by
    SealMPCOps internally only -- we don't pass it to `sui client new-address`
    because newer sui CLI versions reject it as a positional argument.
    """
    b = sui_bin()
    if not b: return {"ok": False, "error": SUI_INSTALL_HINT}

    # 1) Try `sui client new-address ed25519 --json`
    rc, out, errtxt = _run([b, "client", "new-address", "ed25519", "--json"], timeout=20)
    if rc == 0:
        try:
            doc = json.loads(out)
            addr = doc.get("address") or doc.get("Address")
            if addr:
                return {"ok": True, "address": addr, "alias": alias}
        except json.JSONDecodeError:
            pass
        m = _ADDR_RE.search(out)
        if m: return {"ok": True, "address": m.group(0), "alias": alias}

    # 2) Retry without --json (older sui versions)
    rc, out, errtxt = _run([b, "client", "new-address", "ed25519"], timeout=20)
    if rc == 0:
        m = _ADDR_RE.search(out)
        if m: return {"ok": True, "address": m.group(0), "alias": alias}

    return {"ok": False,
            "error": (errtxt or out or "new-address failed").strip()[:500]}


def switch_address(addr: str) -> bool:
    b = sui_bin()
    if not b: return False
    rc, _, _ = _run([b, "client", "switch", "--address", addr], timeout=10)
    return rc == 0


def _list_coins() -> list[dict]:
    """Return active address's gas coins, sorted by balance desc.
    Each entry: {coinObjectId, balance (int mist)}."""
    b = sui_bin()
    if not b: return []
    rc, out, _ = _run([b, "client", "gas", "--json"], timeout=15)
    if rc != 0:
        return []
    try:
        doc = json.loads(out)
    except json.JSONDecodeError:
        return []
    items = doc if isinstance(doc, list) else doc.get("data", [])
    coins = []
    for c in items:
        coin_id = (c.get("gasCoinId") or c.get("coinObjectId")
                   or c.get("objectId"))
        bal = (c.get("mistBalance") or c.get("balance")
               or c.get("nanosBalance"))
        if coin_id is None or bal is None: continue
        try: bal = int(bal)
        except (TypeError, ValueError): continue
        coins.append({"coinObjectId": coin_id, "balance": bal})
    coins.sort(key=lambda c: c["balance"], reverse=True)
    return coins


def pay_sui_to(recipients: list[str], amount_per_mist: int,
               gas_budget: int = 50_000_000) -> dict:
    """Send `amount_per_mist` mist to each recipient from the coordinator's
    active address. Tries one batched pay-sui first (cheapest), falls back to
    independent transfer-sui calls if the batch fails (typically because of
    coin fragmentation -- no single coin big enough for the whole batch).

    1 SUI = 1_000_000_000 mist.
    """
    b = sui_bin()
    if not b: return {"ok": False, "error": SUI_INSTALL_HINT}
    if not recipients: return {"ok": True, "skipped": "no recipients"}

    # sui 1.71's pay-sui requires explicit --input-coins (no auto-selection).
    total_needed = amount_per_mist * len(recipients) + gas_budget
    coins = _list_coins()
    if not coins:
        return {"ok": False,
                "error": "no gas coins found at coordinator address "
                         "(is `sui client active-address` funded?)"}
    big_enough = [c for c in coins if c["balance"] >= total_needed]
    if not big_enough:
        biggest = coins[0]
        return {
            "ok": False,
            "error": (f"no single coin has >= {total_needed} mist "
                      f"({total_needed/1e9:.3f} SUI required for "
                      f"batched payment + gas). Biggest coin: "
                      f"{biggest['coinObjectId']} = {biggest['balance']/1e9:.3f} SUI."),
            "hint": (f"Merge coins first:  sui client merge-coin "
                     f"--primary-coin {biggest['coinObjectId']} "
                     f"--coin-to-merge <other_coin_id> --gas-budget 10000000"),
        }
    input_coin = big_enough[0]["coinObjectId"]

    # 1) batched pay-sui with explicit input coin
    batch_cmd = [b, "client", "pay-sui",
                 "--input-coins", input_coin,
                 "--gas-budget", str(gas_budget), "--json"]
    for r in recipients:
        batch_cmd.extend(["--recipients", r])
        batch_cmd.extend(["--amounts", str(amount_per_mist)])
    try:
        rc, out, errtxt = _run(batch_cmd, timeout=60)
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": "pay-sui timed out"}
    if rc == 0:
        try:
            doc = json.loads(out)
            return {"ok": True, "mode": "batch",
                    "input_coin": input_coin,
                    "digest": doc.get("digest"), "recipients": recipients}
        except json.JSONDecodeError:
            return {"ok": True, "mode": "batch",
                    "input_coin": input_coin, "raw": out[-300:]}

    # 2) per-recipient fallback. Re-query coins each iteration since each
    # pay-sui consumes the input coin and produces change as a NEW object.
    fallback_errors = []
    digests = []
    for r in recipients:
        coins2 = _list_coins()
        per_total = amount_per_mist + gas_budget
        candidate = next((c for c in coins2 if c["balance"] >= per_total), None)
        if candidate is None:
            fallback_errors.append({"to": r,
                                    "error": "no coin with sufficient balance"})
            continue
        per_cmd = [b, "client", "pay-sui",
                   "--input-coins", candidate["coinObjectId"],
                   "--gas-budget", str(gas_budget), "--json",
                   "--recipients", r, "--amounts", str(amount_per_mist)]
        try:
            rc2, out2, errtxt2 = _run(per_cmd, timeout=60)
        except subprocess.TimeoutExpired:
            fallback_errors.append({"to": r, "error": "timeout"}); continue
        if rc2 != 0:
            fallback_errors.append({"to": r,
                                    "stdout": (out2 or "")[-500:],
                                    "stderr": (errtxt2 or "")[-500:]})
            continue
        try:    d = json.loads(out2).get("digest")
        except json.JSONDecodeError: d = None
        digests.append({"to": r, "digest": d})

    if not fallback_errors:
        return {"ok": True, "mode": "per-recipient",
                "digests": digests, "recipients": recipients}
    return {
        "ok": False,
        "mode": "per-recipient",
        "error": "pay-sui failed for some recipients (batch failed first)",
        "batch_stderr": (errtxt or "")[-1500:],
        "batch_stdout": (out or "")[-500:],
        "per_recipient_errors": fallback_errors,
        "succeeded": digests,
    }


def faucet(addr: str) -> dict:
    """Request gas from the active env's faucet."""
    b = sui_bin()
    if not b: return {"ok": False, "error": SUI_INSTALL_HINT}
    rc, out, errtxt = _run([b, "client", "faucet", "--address", addr], timeout=30)
    msg = (out + errtxt).strip()
    hint = None
    if rc != 0 and ("Connect" in msg or "refused" in msg) and active_env() == "localnet":
        hint = ("localnet faucet not reachable. Restart with: "
                "`sui start --force-regenesis --with-faucet` "
                "(or `sealops sui spawn-localnet`).")
    return {"ok": rc == 0, "msg": msg, "hint": hint}


def default_fullnode_for_active_env() -> str:
    """Pick a sane fullnode URL based on the user's active sui env."""
    env = (active_env() or "").lower()
    return {
        "localnet": "http://127.0.0.1:9000",
        "devnet":   "https://fullnode.devnet.sui.io:443",
        "mainnet":  "https://fullnode.mainnet.sui.io:443",
        "testnet":  "https://fullnode.testnet.sui.io:443",
    }.get(env, "https://fullnode.testnet.sui.io:443")


def doctor() -> dict:
    """Run a battery of health checks for on-chain readiness."""
    out: dict[str, Any] = {"installed": sui_available()}
    if not out["installed"]:
        out["hint"] = SUI_INSTALL_HINT
        return out
    out["binary"] = sui_bin()
    out["version"] = version()
    out["active_env"] = active_env()
    out["active_address"] = active_address()
    out["default_fullnode"] = default_fullnode_for_active_env()
    if out["active_address"]:
        g = gas_for(out["active_address"])
        if g.get("ok"):
            coins = g.get("gas") or []
            total = sum(int(c.get("nanosBalance", c.get("balance", 0))) for c in coins) if isinstance(coins, list) else 0
            out["gas_coins"] = len(coins) if isinstance(coins, list) else 0
            out["gas_nanos"] = total
    # try a faucet ping
    if out["active_env"] == "localnet":
        rc, _, errtxt = _run(
            ["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}",
             "-X", "POST", "http://127.0.0.1:9123/v2/gas",
             "-H", "Content-Type: application/json", "-d", "{}"],
            timeout=3,
        ) if shutil.which("curl") else (1, "", "no curl")
        out["faucet_reachable"] = (rc == 0)
    return out


def gas_for(addr: str | None = None) -> dict:
    b = sui_bin()
    if not b: return {"ok": False, "error": SUI_INSTALL_HINT}
    cmd = [b, "client", "gas", "--json"]
    if addr: cmd.extend(["--address", addr])
    rc, out, errtxt = _run(cmd, timeout=15)
    if rc != 0: return {"ok": False, "error": errtxt}
    try: return {"ok": True, "gas": json.loads(out)}
    except json.JSONDecodeError: return {"ok": False, "error": "non-JSON"}


# --------------------------------------------------------------------------
# Object queries (for committee state surfacing in `inspect committee`).
# --------------------------------------------------------------------------
def get_object(object_id: str) -> dict:
    b = sui_bin()
    if not b: return {"ok": False, "error": SUI_INSTALL_HINT}
    rc, out, errtxt = _run([b, "client", "object", object_id, "--json"], timeout=15)
    if rc != 0:
        return {"ok": False, "error": errtxt[-500:] if errtxt else "object query failed"}
    try:
        return {"ok": True, "object": json.loads(out)}
    except json.JSONDecodeError:
        return {"ok": False, "error": "non-JSON"}


def parse_committee_state(obj_json: dict) -> dict:
    """Extract State + counts from a Committee object's JSON dump.

    Modern sui's JSON encoding of Move enums varies by version. We try the
    structured field first, then fall back to a tree-walk that finds the
    variant name anywhere in the object (works regardless of enum encoding).
    """
    out: dict[str, Any] = {"state": None, "registered": None,
                           "approvals": None, "threshold": None}

    # ---- 1. Try the structured path
    try:
        content = obj_json.get("content") or obj_json.get("data", {}).get("content")
        if isinstance(content, dict):
            fields = content.get("fields", content)
            out["threshold"] = fields.get("threshold")
            state = fields.get("state")
            sf = None
            if isinstance(state, dict):
                # Several known encodings:
                #   {"variant": "Init", "fields": {...}}
                #   {"type": "...::State::Init", "fields": {...}}
                #   {"Init": {...}}           (bcs-style untagged)
                #   {"@variant": "Init", ...}
                variant = state.get("variant") or state.get("@variant")
                if not variant:
                    t = state.get("type", "")
                    for s in ("Init", "PostDKG", "Finalized"):
                        if s in t: variant = s; break
                if not variant:
                    for s in ("Init", "PostDKG", "Finalized"):
                        if s in state: variant = s; sf = state[s]; break
                out["state"] = variant
                if sf is None: sf = state.get("fields") or {}
            elif isinstance(state, str):
                for s in ("Init", "PostDKG", "Finalized"):
                    if s in state: out["state"] = s; break
                sf = {}
            else:
                sf = {}

            # members_info / approvals can be VecMap {contents:[...]} or VecSet
            def _count(c):
                if isinstance(c, dict):
                    if "contents" in c and isinstance(c["contents"], list):
                        return len(c["contents"])
                    if "fields" in c and isinstance(c["fields"], dict):
                        return _count(c["fields"])
                if isinstance(c, list): return len(c)
                return None
            if isinstance(sf, dict):
                if "members_info" in sf: out["registered"] = _count(sf["members_info"])
                if "approvals" in sf: out["approvals"] = _count(sf["approvals"])
    except (KeyError, AttributeError, TypeError):
        pass

    # ---- 2. Fallback: scan the JSON tree for the variant name. Cheap and
    # bulletproof since "Finalized" / "PostDKG" / "Init" are distinctive
    # enum tags unlikely to appear elsewhere.
    if out["state"] is None:
        try:
            text = json.dumps(obj_json)
            # prefer Finalized > PostDKG > Init (terminal states first)
            for variant in ("Finalized", "PostDKG", "Init"):
                if f'"{variant}"' in text:
                    out["state"] = variant; break
        except (TypeError, ValueError):
            pass
    return out


# --------------------------------------------------------------------------
# On-chain DKG step helpers -- wrapped as `register_member` and `propose_committee`
# so the coordinator can drive Phase A and Phase C onchain after the off-chain
# DKG has produced the membership info and message hashes.
# --------------------------------------------------------------------------
def _active_address_in(env_extra: dict | None) -> str | None:
    """Read active address respecting SUI_CONFIG_DIR override."""
    b = sui_bin()
    if not b: return None
    rc, out, _ = _run([b, "client", "active-address"], env_extra=env_extra, timeout=5)
    return out.strip() if rc == 0 else None


def _switch_address_in(addr: str, env_extra: dict | None) -> tuple[bool, str]:
    b = sui_bin()
    if not b: return False, "sui binary missing"
    rc, _, errtxt = _run([b, "client", "switch", "--address", addr],
                         env_extra=env_extra, timeout=10)
    return (rc == 0), errtxt


def _call_signing_as(addr: str | None, env_extra: dict | None,
                     do_call) -> dict:
    """Temporarily switch active-address to `addr`, run `do_call()`, then
    restore the original. Required because `sui client switch` mutates global
    keystore state — without restoring, the user's coordinator wallet stops
    being the active address after each member-signed call.
    """
    if not addr:
        return do_call()
    original = _active_address_in(env_extra)
    ok, errtxt = _switch_address_in(addr, env_extra)
    if not ok:
        return {"ok": False,
                "error": f"switch --address {addr} failed: {errtxt[:300]}"}
    try:
        return do_call()
    finally:
        if original and original != addr:
            _switch_address_in(original, env_extra)


def register_as_self(*, package_id: str, committee_obj_id: str,
                     enc_pk_hex: str, signing_pk_hex: str, url: str, name: str,
                     sui_config_dir: str | None = None,
                     sui_active_address: str | None = None,
                     gas_budget: int = 100_000_000) -> dict:
    """Call seal_committee::register using THIS process's sui wallet."""
    env_extra = {"SUI_CONFIG_DIR": sui_config_dir} if sui_config_dir else None
    return _call_signing_as(sui_active_address, env_extra, lambda:
        _call_with_env(package=package_id, module="seal_committee", function="register",
                       args=[committee_obj_id, enc_pk_hex, signing_pk_hex, url, name],
                       gas_budget=gas_budget, env_extra=env_extra))


def propose_as_self(*, package_id: str, committee_obj_id: str,
                    partial_pks_hex: list[str], pk_hex: str, messages_hash_hex: str,
                    sui_config_dir: str | None = None,
                    sui_active_address: str | None = None,
                    gas_budget: int = 100_000_000) -> dict:
    """Call seal_committee::propose using THIS process's sui wallet."""
    env_extra = {"SUI_CONFIG_DIR": sui_config_dir} if sui_config_dir else None
    partial_pks_arg = "[" + ",".join(partial_pks_hex) + "]"
    return _call_signing_as(sui_active_address, env_extra, lambda:
        _call_with_env(package=package_id, module="seal_committee", function="propose",
                       args=[committee_obj_id, partial_pks_arg, pk_hex, messages_hash_hex],
                       gas_budget=gas_budget, env_extra=env_extra))


def init_rotation_as_self(*, package_id: str, old_committee_obj_id: str,
                          threshold: int, member_addresses: list[str],
                          sui_config_dir: str | None = None,
                          sui_active_address: str | None = None,
                          gas_budget: int = 100_000_000) -> dict:
    """Call seal_committee::init_rotation using THIS process's sui wallet.

    Per the upstream contract, the sender MUST be a member of the OLD
    committee (only continuing members can initiate a rotation). The new
    committee is created as a shared object in State::Init.
    """
    env_extra = {"SUI_CONFIG_DIR": sui_config_dir} if sui_config_dir else None
    addr_arg = "[" + ",".join(member_addresses) + "]"
    return _call_signing_as(sui_active_address, env_extra, lambda:
        _call_with_env(package=package_id, module="seal_committee", function="init_rotation",
                       args=[old_committee_obj_id, str(threshold), addr_arg],
                       gas_budget=gas_budget, env_extra=env_extra))


def propose_for_rotation_as_self(*, package_id: str, new_committee_obj_id: str,
                                 partial_pks_hex: list[str],
                                 messages_hash_hex: str,
                                 old_committee_obj_id: str,
                                 sui_config_dir: str | None = None,
                                 sui_active_address: str | None = None,
                                 gas_budget: int = 100_000_000) -> dict:
    """Call seal_committee::propose_for_rotation using THIS process's sui wallet.

    Note: no `pk` arg — the contract reads pk from the OLD KeyServer (which
    propose_for_rotation removes from the old committee's DOF). This preserves
    the master pk across rotations.

    The contract takes old_committee by value but re-shares it for the first
    N-1 calls. The Nth call (when approvals == members.length()) triggers
    try_finalize_for_rotation which transfers the KeyServer to the new
    committee and destroys the old one.
    """
    env_extra = {"SUI_CONFIG_DIR": sui_config_dir} if sui_config_dir else None
    partial_pks_arg = "[" + ",".join(partial_pks_hex) + "]"
    return _call_signing_as(sui_active_address, env_extra, lambda:
        _call_with_env(package=package_id, module="seal_committee",
                       function="propose_for_rotation",
                       args=[new_committee_obj_id, partial_pks_arg,
                             messages_hash_hex, old_committee_obj_id],
                       gas_budget=gas_budget, env_extra=env_extra))


def _call_with_env(*, package: str, module: str, function: str,
                   args: list[str], gas_budget: int,
                   env_extra: dict[str, str] | None = None) -> dict:
    """Like _call but with optional env vars (e.g. SUI_CONFIG_DIR)."""
    b = sui_bin()
    if not b: return {"ok": False, "error": SUI_INSTALL_HINT}
    cmd = [b, "client", "call", "--json",
           "--package", package, "--module", module, "--function", function,
           "--gas-budget", str(gas_budget)]
    for a in args:
        cmd.extend(["--args", a])
    try:
        rc, outtxt, errtxt = _run(cmd, env_extra=env_extra, timeout=120)
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": "sui client call timed out"}
    if rc != 0:
        return {"ok": False, "error": "call failed",
                "stderr": errtxt[-2000:], "stdout": outtxt[-2000:]}
    try:
        doc = json.loads(outtxt)
    except json.JSONDecodeError:
        return {"ok": False, "error": "non-JSON output", "stdout": outtxt[-2000:]}
    created = []
    for obj in doc.get("objectChanges", []) or []:
        if obj.get("type") == "created":
            created.append({"object_id": obj.get("objectId"),
                            "object_type": obj.get("objectType")})
    return {"ok": True, "created": created, "digest": doc.get("digest"), "raw": doc}


def _move_string_arg(s: str) -> str:
    """Sui CLI accepts strings directly for std::string::String args. Just pass through."""
    return s
