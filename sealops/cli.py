#!/usr/bin/env python3
"""SealMPCOps -- REPL coordinator for Seal MPC committees on Sui."""

from __future__ import annotations

import argparse
import atexit
import datetime
import hashlib
import http.server
import json
import os
import pathlib
import secrets
import shlex
import signal
import socket
import socketserver
import subprocess
import sys
import threading
import time
import traceback
import urllib.error
import urllib.parse
import urllib.request

from . import aggregator as aggregator_mod
from . import bls as bls_mod
from . import config as cfg
from . import sui as sui_mod

# ============================================================================
#                                 PATHS
# ============================================================================
HOME = cfg.DEFAULT_HOME
COMMITTEES_DIR  = HOME / "committees"
MEMBERS_DIR     = HOME / "local-members"
AGGREGATORS_DIR = HOME / "aggregators"
STATE_FILE      = HOME / "state.json"

DEFAULT_MEMBER_PORT_BASE     = 9100
DEFAULT_AGGREGATOR_PORT_BASE = 9300
PRIME = (1 << 256) - 189

# ============================================================================
#                              COLOR / OUTPUT
# ============================================================================
USE_COLOR = sys.stdout.isatty() and os.environ.get("NO_COLOR") is None
JSON_MODE = False


class C:
    if USE_COLOR:
        R, DIM, BOLD = "\033[0m", "\033[2m", "\033[1m"
        CYAN, GRN, YEL, RED, BLU, MAG, GRY = (
            "\033[36m", "\033[32m", "\033[33m",
            "\033[31m", "\033[34m", "\033[35m", "\033[90m",
        )
    else:
        R = DIM = BOLD = CYAN = GRN = YEL = RED = BLU = MAG = GRY = ""


def info(msg):    print(f"{C.CYAN}>{C.R} {msg}")
def ok(msg):      print(f"{C.GRN}OK{C.R} {msg}")
def warn(msg):    print(f"{C.YEL}!{C.R} {msg}")
def err(msg):     print(f"{C.RED}X{C.R} {msg}")
def section(t):   print(f"\n{C.BOLD}{t}{C.R}")
def dim(msg):     print(f"{C.GRY}{msg}{C.R}")
def emit_json(o): print(json.dumps(o, indent=2, default=str))


def short(s, n=12):
    if not s: return "--"
    s = str(s)
    return s if len(s) <= n + 3 else f"{s[:n]}..."


def now_iso():
    return datetime.datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")


def new_key(prefix="k"):
    return f"{prefix}_{secrets.token_urlsafe(24)}"


# ============================================================================
#                            TOY THRESHOLD CRYPTO
# ============================================================================
def field_rand():
    return secrets.randbelow(PRIME)


def shamir_split(secret, threshold, n):
    if threshold < 1 or threshold > n:
        raise ValueError(f"bad threshold {threshold} for n={n}")
    coeffs = [secret] + [field_rand() for _ in range(threshold - 1)]
    out = []
    for x in range(1, n + 1):
        y, xp = 0, 1
        for c in coeffs:
            y = (y + c * xp) % PRIME
            xp = (xp * x) % PRIME
        out.append((x, y))
    return out


def shamir_reconstruct(shares):
    secret = 0
    for j, (xj, yj) in enumerate(shares):
        num, den = 1, 1
        for m, (xm, _) in enumerate(shares):
            if m == j: continue
            num = (num * (-xm)) % PRIME
            den = (den * (xj - xm)) % PRIME
        lam = (num * pow(den, -1, PRIME)) % PRIME
        secret = (secret + yj * lam) % PRIME
    return secret


# ============================================================================
#                              PERSISTENCE
# ============================================================================
def ensure_dirs():
    for d in (HOME, COMMITTEES_DIR, MEMBERS_DIR, AGGREGATORS_DIR):
        d.mkdir(parents=True, exist_ok=True)


def load_state():
    ensure_dirs()
    if not STATE_FILE.exists():
        return {"committees": {}, "spawned": {}, "aggregators_spawned": {}}
    try:
        return json.loads(STATE_FILE.read_text())
    except json.JSONDecodeError:
        warn(f"state file corrupt, starting fresh: {STATE_FILE}")
        return {"committees": {}, "spawned": {}, "aggregators_spawned": {}}


def save_state(s):
    ensure_dirs()
    tmp = STATE_FILE.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(s, indent=2, default=str))
    tmp.replace(STATE_FILE)


def committee_dir(cid):
    d = COMMITTEES_DIR / cid
    d.mkdir(parents=True, exist_ok=True)
    return d


def committee_path(cid):
    return committee_dir(cid) / "committee.json"


def write_committee(cid, doc):
    committee_path(cid).write_text(json.dumps(doc, indent=2, default=str))


def load_committee(cid):
    p = committee_path(cid)
    if not p.exists():
        return None
    return json.loads(p.read_text())


def append_jsonl(path, entry):
    entry = {"ts": now_iso(), **entry}
    with open(path, "a") as f:
        f.write(json.dumps(entry, default=str) + "\n")


def log_dkg(cid, entry):   append_jsonl(committee_dir(cid) / "dkg.jsonl", entry)
def log_event(cid, entry): append_jsonl(committee_dir(cid) / "events.jsonl", entry)


# ============================================================================
#                              HTTP CLIENT
# ============================================================================
def http_req(url, method="GET", body=None, timeout=10, bearer=None):
    data = json.dumps(body).encode() if body is not None else None
    headers = {"Content-Type": "application/json"}
    if bearer:
        headers["Authorization"] = f"Bearer {bearer}"
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        try: payload = json.loads(e.read().decode())
        except Exception: payload = {}
        # Preserve all payload fields so callers see per-member errors,
        # diagnostic counts, etc. — not just the top-level "error" msg.
        extra = {k: v for k, v in payload.items() if k != "error"} if isinstance(payload, dict) else {}
        return {"_error": "http", "code": e.code,
                "msg": payload.get("error") or str(e), **extra}
    except (urllib.error.URLError, socket.timeout, ConnectionError) as e:
        return {"_error": "network", "msg": str(e)}


def is_err(resp):
    return isinstance(resp, dict) and "_error" in resp


# ============================================================================
#                       MEMBER DAEMON
# ============================================================================
def run_member(port, name, addr, state_dir, coord_key, api_key, sui_fullnode_url,
               bind: str = "127.0.0.1",
               sui_config_dir: str | None = None,
               sui_active_address: str | None = None):
    """
    Run a Seal MPC member key-server daemon.

    Auth model
        Authorization: Bearer <coord_key>   -> DKG (Phase A/B/C) + /admin/*
        Authorization: Bearer <api_key>     -> /seal/* (aggregator-facing)
        no auth                             -> /health, /info

    `bind` defaults to 127.0.0.1 (local-demo only). For a real operator
    deployment, pass --bind 0.0.0.0 so the coordinator + aggregator can reach
    the daemon from another machine. In production, run behind an API gateway
    or reverse proxy for TLS termination.
    """
    sd = pathlib.Path(state_dir)
    sd.mkdir(parents=True, exist_ok=True)
    state_path = sd / "state.json"
    if state_path.exists():
        try: mstate = json.loads(state_path.read_text())
        except Exception: mstate = {}
    else:
        mstate = {}
    mstate.setdefault("name", name)
    mstate.setdefault("address", addr)
    mstate.setdefault("port", port)
    mstate.setdefault("version", "0.3.0-prototype")
    mstate.setdefault("started", now_iso())
    mstate.setdefault("sui_fullnode_url", sui_fullnode_url)
    mstate["sui_fullnode_url"] = sui_fullnode_url
    mstate.setdefault("committees", {})
    mstate.setdefault("dkg_sessions", {})
    mstate.setdefault("seal_stats", {"fetch_partial_calls": 0, "denied": 0})
    lock = threading.Lock()

    def persist():
        tmp = state_path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(mstate, indent=2, default=str))
        tmp.replace(state_path)

    def write_share(cid, version, x, y):
        p = sd / f"share-{cid}-v{version}.bin"
        p.write_bytes(y.to_bytes(32, "big"))
        os.chmod(p, 0o600)
        return str(p)

    def read_share(cid, version):
        p = sd / f"share-{cid}-v{version}.bin"
        if not p.exists(): return None
        return int.from_bytes(p.read_bytes(), "big")

    persist()

    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt, *a): pass

        def _send(self, code, body):
            data = json.dumps(body, default=str).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _body(self):
            n = int(self.headers.get("Content-Length", "0"))
            return json.loads(self.rfile.read(n)) if n else {}

        def _bearer(self):
            auth = self.headers.get("Authorization", "")
            return auth[7:] if auth.startswith("Bearer ") else None

        def _require(self, key_name, key_value):
            tok = self._bearer()
            if tok is None:
                self._send(401, {"error": f"missing {key_name}"}); return False
            if tok != key_value:
                self._send(403, {"error": f"bad {key_name}"}); return False
            return True

        def do_GET(self):
            with lock:
                try:
                    if self.path == "/health":
                        self._send(200, {"status": "ok", "name": name, "ts": now_iso()})
                    elif self.path == "/info":
                        self._send(200, {
                            "name": name, "address": addr, "port": port,
                            "version": mstate["version"], "started": mstate["started"],
                            "sui_fullnode_url": mstate["sui_fullnode_url"],
                            "committees": [
                                {"id": cid, **{k: v for k, v in c.items() if k != "share_path"}}
                                for cid, c in mstate["committees"].items()
                            ],
                            "active_sessions": list(mstate["dkg_sessions"].keys()),
                            "seal_stats": mstate["seal_stats"],
                        })
                    elif self.path == "/state":
                        if not self._require("coord_key", coord_key): return
                        safe = {k: v for k, v in mstate.items()}
                        for sess in safe.get("dkg_sessions", {}).values():
                            sess.pop("secret", None)
                            sess.pop("received_shares", None)
                        self._send(200, safe)
                    elif self.path.startswith("/share/"):
                        # public proof-of-share (hash only -- share itself stays local)
                        parts = self.path.strip("/").split("/")
                        if len(parts) == 3:
                            _, cid, vlbl = parts
                            ver = int(vlbl.lstrip("v"))
                            p = sd / f"share-{cid}-v{ver}.bin"
                            if not p.exists():
                                self._send(404, {"error": "no share"}); return
                            h = hashlib.sha256(p.read_bytes()).hexdigest()
                            self._send(200, {"exists": True, "share_hash": h,
                                             "version": ver, "committee_id": cid})
                            return
                        self._send(400, {"error": "bad path"})
                    else:
                        self._send(404, {"error": "not found"})
                except Exception as e:
                    self._send(500, {"error": str(e), "trace": traceback.format_exc()})

        def do_POST(self):
            with lock:
                try:
                    p = self.path
                    # ----- /dkg/* and /admin/* require coord_key
                    if p.startswith("/dkg/") or p.startswith("/admin/"):
                        if not self._require("coord_key", coord_key):
                            return
                    # ----- /seal/* require the member's api_key
                    elif p.startswith("/seal/"):
                        if not self._require("api_key", api_key):
                            return

                    body = self._body()
                    if p == "/dkg/register":
                        sid = body["session_id"]
                        ephemeral_pk = secrets.token_hex(32)
                        mstate["dkg_sessions"][sid] = {
                            "phase": "A", "committee_id": body["committee_id"],
                            "version": body.get("version", 0),
                            "threshold": body["threshold"],
                            "party_id": body["party_id"], "n": body["n"],
                            "ephemeral_pk": ephemeral_pk,
                            "secret": field_rand(),
                            "received_shares": {},
                            "started": now_iso(),
                        }
                        persist()
                        self._send(200, {
                            "ok": True, "ephemeral_pk": ephemeral_pk,
                            "address": addr, "server_name": name,
                            "server_url": f"http://127.0.0.1:{port}",
                            "sui_fullnode_url": mstate["sui_fullnode_url"],
                        })
                    elif p == "/dkg/produce-shares":
                        sid = body["session_id"]
                        sess = mstate["dkg_sessions"][sid]
                        shares = shamir_split(sess["secret"], sess["threshold"], sess["n"])
                        sess["phase"] = "B-produced"
                        persist()
                        self._send(200, {
                            "ok": True, "party_id": sess["party_id"],
                            "shares": [{"to_party": x, "x": x, "y": str(y)} for (x, y) in shares],
                        })
                    elif p == "/dkg/receive-share":
                        sid = body["session_id"]
                        sess = mstate["dkg_sessions"][sid]
                        fp = int(body["from_party"])
                        sess["received_shares"][str(fp)] = {"x": int(body["x"]), "y": str(body["y"])}
                        persist()
                        self._send(200, {"ok": True, "received_total": len(sess["received_shares"])})
                    elif p == "/dkg/finalize":
                        sid = body["session_id"]
                        sess = mstate["dkg_sessions"][sid]
                        if len(sess["received_shares"]) != sess["n"]:
                            self._send(400, {"error": "missing shares",
                                             "got": len(sess["received_shares"]),
                                             "expected": sess["n"]})
                            return
                        final_y = 0
                        for fp, sh in sess["received_shares"].items():
                            final_y = (final_y + int(sh["y"])) % PRIME
                        cid = sess["committee_id"]
                        version = sess["version"]
                        share_path = write_share(cid, version, sess["party_id"], final_y)
                        pk_contrib = hashlib.sha256(str(sess["secret"]).encode()).hexdigest()
                        mstate["committees"][cid] = {
                            "version": version, "party_id": sess["party_id"],
                            "share_path": share_path,
                            "threshold": sess["threshold"], "n": sess["n"],
                            "finalized_at": now_iso(),
                        }
                        del mstate["dkg_sessions"][sid]
                        persist()
                        self._send(200, {
                            "ok": True, "party_id": sess["party_id"],
                            "share_path": share_path, "pk_contribution": pk_contrib,
                        })
                    elif p == "/dkg/abort":
                        sid = body.get("session_id")
                        if sid: mstate["dkg_sessions"].pop(sid, None)
                        persist()
                        self._send(200, {"ok": True})

                    elif p == "/dkg/register-onchain":
                        # Member signs its own register tx using its configured wallet.
                        # This is what makes remote operation work — the coordinator
                        # never has access to the member's private key.
                        try:
                            r = sui_mod.register_as_self(
                                package_id=body["package_id"],
                                committee_obj_id=body["committee_obj_id"],
                                enc_pk_hex=body["enc_pk"],
                                signing_pk_hex=body["signing_pk"],
                                url=body["url"], name=body["name"],
                                sui_config_dir=sui_config_dir,
                                sui_active_address=sui_active_address,
                            )
                        except Exception as e:
                            self._send(500, {"ok": False, "error": str(e)}); return
                        self._send(200 if r.get("ok") else 500, r)

                    elif p == "/dkg/propose-onchain":
                        try:
                            r = sui_mod.propose_as_self(
                                package_id=body["package_id"],
                                committee_obj_id=body["committee_obj_id"],
                                partial_pks_hex=body["partial_pks"],
                                pk_hex=body["pk"],
                                messages_hash_hex=body["messages_hash"],
                                sui_config_dir=sui_config_dir,
                                sui_active_address=sui_active_address,
                            )
                        except Exception as e:
                            self._send(500, {"ok": False, "error": str(e)}); return
                        self._send(200 if r.get("ok") else 500, r)

                    elif p == "/dkg/init-rotation-onchain":
                        # Called by ONE continuing member during a rotation to
                        # create the new Committee object on-chain. The contract
                        # requires the sender to be in the OLD committee.
                        try:
                            r = sui_mod.init_rotation_as_self(
                                package_id=body["package_id"],
                                old_committee_obj_id=body["old_committee_obj_id"],
                                threshold=int(body["threshold"]),
                                member_addresses=body["member_addresses"],
                                sui_config_dir=sui_config_dir,
                                sui_active_address=sui_active_address,
                            )
                        except Exception as e:
                            self._send(500, {"ok": False, "error": str(e)}); return
                        self._send(200 if r.get("ok") else 500, r)

                    elif p == "/dkg/propose-rotation-onchain":
                        try:
                            r = sui_mod.propose_for_rotation_as_self(
                                package_id=body["package_id"],
                                new_committee_obj_id=body["new_committee_obj_id"],
                                partial_pks_hex=body["partial_pks"],
                                messages_hash_hex=body["messages_hash"],
                                old_committee_obj_id=body["old_committee_obj_id"],
                                sui_config_dir=sui_config_dir,
                                sui_active_address=sui_active_address,
                            )
                        except Exception as e:
                            self._send(500, {"ok": False, "error": str(e)}); return
                        self._send(200 if r.get("ok") else 500, r)

                    elif p == "/seal/fetch_partial":
                        # Aggregator-facing endpoint. In real Seal: dry-runs the
                        # given tx_bytes (seal_approve) against the local Sui
                        # fullnode, then returns a partial decryption response
                        # signed with this member's key share.
                        # Prototype:
                        #   - skips the dry-run (logs intent)
                        #   - returns a deterministic commitment = sha256(share || id || req_id)
                        mstate["seal_stats"]["fetch_partial_calls"] += 1
                        cid = body.get("committee_id") or _infer_active_committee(mstate)
                        version = body.get("version")
                        c = mstate["committees"].get(cid)
                        if not c:
                            self._send(404, {"error": f"member not in committee {cid}"})
                            return
                        if version is None:
                            version = c["version"]
                        share = read_share(cid, version)
                        if share is None:
                            self._send(404, {"error": f"no share for {cid} v{version}"})
                            return
                        ident = body.get("id", "")
                        req_id = body.get("req_id", "")
                        material = (str(share) + "|" + ident + "|" + req_id).encode()
                        commitment = hashlib.sha256(material).hexdigest()
                        persist()
                        self._send(200, {
                            "ok": True,
                            "party_id": c["party_id"],
                            "server_name": name,
                            "committee_id": cid,
                            "version": version,
                            "commitment": commitment,
                            "fullnode_used": mstate["sui_fullnode_url"],
                            "policy_check": "stubbed (real impl dry-runs seal_approve)",
                        })

                    elif p == "/admin/reveal-share":
                        cid = body["committee_id"]
                        version = body["version"]
                        path = sd / f"share-{cid}-v{version}.bin"
                        if not path.exists():
                            self._send(404, {"error": "no share"}); return
                        y = int.from_bytes(path.read_bytes(), "big")
                        info_ = mstate["committees"].get(cid, {})
                        self._send(200, {"x": info_.get("party_id"), "y": str(y)})
                    elif p == "/admin/rotate-api-key":
                        # Coordinator can request the member to rotate its api_key
                        # -- for prototype we just record the desire and the new key
                        # is given by the coordinator (in real impl the member generates it).
                        new_key = body.get("new_api_key")
                        if not new_key:
                            self._send(400, {"error": "new_api_key required"}); return
                        # In prototype: the daemon does NOT rotate its key in place
                        # (would require process restart). Record the request only.
                        mstate.setdefault("admin_requests", []).append(
                            {"kind": "rotate_api_key", "ts": now_iso()})
                        persist()
                        self._send(200, {"ok": True,
                                         "note": "prototype: api key rotation requires daemon restart"})
                    else:
                        self._send(404, {"error": "not found"})
                except KeyError as e:
                    self._send(400, {"error": f"missing field {e}"})
                except Exception as e:
                    self._send(500, {"error": str(e), "trace": traceback.format_exc()})

    socketserver.ThreadingTCPServer.allow_reuse_address = True
    srv = socketserver.ThreadingTCPServer((bind, port), H)
    print(f"[member {name}] listening http://{bind}:{port}  "
          f"state={sd}  fullnode={sui_fullnode_url}")
    sys.stdout.flush()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        srv.shutdown()


def _infer_active_committee(mstate):
    cmts = mstate.get("committees", {})
    if len(cmts) == 1:
        return next(iter(cmts))
    return None


# ============================================================================
#                           PORT / PROCESS UTIL
# ============================================================================
def free_port(start):
    p = start
    while True:
        s = socket.socket()
        try:
            s.bind(("127.0.0.1", p))
            s.close()
            return p
        except OSError:
            p += 1
        finally:
            try: s.close()
            except Exception: pass


def kill_pid(pid):
    try:
        os.kill(pid, signal.SIGTERM); return True
    except (ProcessLookupError, PermissionError):
        return False


def _pid_alive(pid) -> bool:
    """Cheap liveness check -- signal 0 returns success if the process exists."""
    try:
        os.kill(int(pid), 0)
        return True
    except (ProcessLookupError, ValueError):
        return False
    except PermissionError:
        # Process exists but we can't signal it -- counts as alive.
        return True


def prune_dead_spawned(state, *, kind: str) -> list[str]:
    """Drop entries from `spawned` / `aggregators_spawned` whose PIDs are gone.
    Returns the names that were pruned."""
    key = "spawned" if kind == "member" else "aggregators_spawned"
    table = state.get(key, {})
    dead = [n for n, m in table.items() if not _pid_alive(m.get("pid"))]
    if dead:
        for n in dead:
            del table[n]
        save_state(state)
    return dead


# ============================================================================
#                              MEMBER COMMANDS
# ============================================================================
def cmd_spawn_members(state, args):
    """spawn-members N [--fullnode-url URL] [--no-sui] [--no-faucet]

    Auto-prunes any spawned members whose processes are no longer running
    (e.g. killed by a previous session or system reboot).

    By default, if the `sui` binary is available, each member is provisioned
    with a real Sui Ed25519 keypair via `sui client new-address`. If the
    active env is localnet/devnet/testnet, a faucet drip funds gas. This makes
    members ready for `create-committee --on-chain` without further setup.

    Use --no-sui to fall back to random hex placeholder addresses (off-chain only).
    """
    kv, pos = parse_kv(args)
    n = int(pos[0]) if pos else 3
    pruned = prune_dead_spawned(state, kind="member")
    if pruned:
        dim(f"  (pruned {len(pruned)} dead member entries: {', '.join(pruned)})")
    cfg_doc = cfg.load()
    use_sui = sui_mod.sui_available() and not kv.get("no-sui")
    no_fund = bool(kv.get("no-fund"))
    fund_amount_mist = int(kv.get("fund-amount", 200_000_000))   # 0.2 SUI per member
    # User-supplied pre-funded addresses (skips auto-create + auto-fund).
    use_addresses = []
    if kv.get("use-addresses"):
        use_addresses = [a.strip() for a in str(kv["use-addresses"]).split(",") if a.strip()]
        n = len(use_addresses)
    # Funding strategy: localnet/devnet use the local faucet; testnet/mainnet
    # use coordinator-pays-members because `sui client faucet` is unreliable
    # against the public testnet HTTP endpoint.
    active_env = (sui_mod.active_env() or "").lower() if use_sui else ""
    use_faucet = (use_sui and active_env in ("localnet", "devnet")
                  and not no_fund and not use_addresses)
    use_coord_pay = (use_sui and active_env in ("testnet", "mainnet")
                     and not no_fund and not use_addresses)
    # Default fullnode URL: track sui active-env when sui is available; otherwise
    # fall back to the config default. Explicit --fullnode-url always wins.
    if kv.get("fullnode-url"):
        fullnode_url = kv["fullnode-url"]
    elif use_sui:
        fullnode_url = sui_mod.default_fullnode_for_active_env()
    else:
        fullnode_url = (cfg_doc["coordinator"].get("default_sui_fullnode_url")
                        or "https://fullnode.testnet.sui.io:443")
    base = DEFAULT_MEMBER_PORT_BASE
    spawned = state.setdefault("spawned", {})
    new = []
    if use_sui:
        info(f"sui detected -- env={sui_mod.active_env()}  fullnode={fullnode_url}")
        if use_addresses:
            info(f"using {len(use_addresses)} pre-existing address(es) -- "
                 "assumed already funded")
        else:
            info("provisioning a real Sui wallet per member via `sui client new-address`")
            if use_coord_pay:
                info(f"funding via coordinator pay-sui ({fund_amount_mist/1e9:.2f} SUI / member)")
            elif use_faucet:
                info("funding via local faucet")
            else:
                info("funding skipped -- members will need gas before on-chain ops")
    for _ in range(n):
        port = free_port(base)
        while str(port) in {str(v["port"]) for v in spawned.values()}:
            port += 1
        name = f"node-{port}"
        # Provision Sui address (or use a pre-existing one). Funding happens
        # in a single batched pay-sui below (testnet/mainnet) or per-address
        # faucet here (localnet/devnet). --use-addresses bypasses both.
        sui_wallet = False
        if use_addresses:
            addr = use_addresses[len(new)]
            sui_wallet = True  # caller asserts this address is in their keystore
        elif use_sui:
            r = sui_mod.new_address(alias=name)
            if r.get("ok") and r.get("address"):
                addr = r["address"]
                sui_wallet = True
                if use_faucet:
                    fres = sui_mod.faucet(addr)
                    if not fres.get("ok"):
                        warn(f"  faucet for {name} failed: {fres.get('msg', '')[:200]}")
                        if fres.get("hint"):
                            dim(f"     hint: {fres['hint']}")
            else:
                warn(f"  sui new-address failed for {name}: "
                     f"{(r.get('error') or '')[:200]}")
                dim("     falling back to hex placeholder -- on-chain ops will fail "
                    "for this member")
                addr = "0x" + secrets.token_hex(32)
        else:
            addr = "0x" + secrets.token_hex(32)
        coord_key = new_key("ck")
        api_key   = new_key("ak")
        sd = MEMBERS_DIR / f"member-{port}"
        # Wipe any leftover state from prior sessions on this port. Each
        # `spawn-members` produces a fresh ephemeral daemon — inheriting
        # state.json (which may carry an old committee) breaks fetch_partial's
        # _infer_active_committee on the next test-local.
        if sd.exists():
            import shutil as _shutil
            _shutil.rmtree(sd, ignore_errors=True)
        sd.mkdir(parents=True, exist_ok=True)
        # When a real sui wallet was provisioned, tell the daemon to sign
        # register/propose as that address using the user's ~/.sui keystore.
        # For remote operators, they'd pass their own --sui-config-dir.
        member_args = [sys.executable, "-m", "sealops", "member",
                       "--port", str(port), "--name", name,
                       "--addr", addr, "--state-dir", str(sd),
                       "--coord-key", coord_key,
                       "--api-key", api_key,
                       "--sui-fullnode-url", fullnode_url]
        if sui_wallet:
            member_args.extend(["--sui-active-address", addr])
        p = subprocess.Popen(
            member_args,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        spawned[name] = {
            "port": port, "pid": p.pid, "address": addr,
            "state_dir": str(sd), "started": now_iso(),
            "coord_key": coord_key, "api_key": api_key,
            "sui_fullnode_url": fullnode_url,
            "sui_wallet": sui_wallet,           # True only if address is in keystore
            "sui_active_address": addr if sui_wallet else None,
        }
        new.append(name)
        base = port + 1
        tag = (f"  [{C.GRN}sui-wallet{C.R}]" if sui_wallet
               else (f"  [{C.YEL}hex placeholder{C.R}]" if use_sui else ""))
        info(f"spawning {C.BOLD}{name}{C.R} pid={p.pid} addr={short(addr,10)} "
             f"fullnode={short(fullnode_url,28)}{tag}")
    save_state(state)

    # Batch-fund newly-created Sui wallets from the coordinator's address on
    # testnet/mainnet (one tx, all members). Skips members whose address is
    # a hex placeholder (no sui_wallet).
    if use_coord_pay:
        funded = [spawned[nm]["address"] for nm in new if spawned[nm].get("sui_wallet")]
        if funded:
            funder = sui_mod.active_address()
            info(f"paying {len(funded)} member(s) {fund_amount_mist/1e9:.2f} SUI each "
                 f"from coordinator {short(funder, 14)}")
            r = sui_mod.pay_sui_to(funded, fund_amount_mist)
            if r.get("ok"):
                mode = r.get("mode", "?")
                if mode == "batch":
                    ok(f"funded (batched) -- tx {short(r.get('digest',''), 16)}")
                else:
                    ok(f"funded ({len(r.get('digests', []))} per-recipient txs)")
            else:
                err(f"funding failed: {r.get('error')}")
                if r.get("batch_stderr"):
                    section("batched pay-sui stderr"); print(r["batch_stderr"])
                if r.get("batch_stdout"):
                    section("batched pay-sui stdout"); print(r["batch_stdout"])
                if r.get("per_recipient_errors"):
                    section("per-recipient pay-sui errors")
                    for e in r["per_recipient_errors"]:
                        print(f"  to={e['to']}: {e.get('error') or e.get('stderr', '')[:300]}")
                section("how to proceed")
                print("  Likely cause: coin fragmentation (no single coin big enough")
                print("  for batch + gas). To bypass auto-funding:")
                print()
                print("    # outside sealmpcops:")
                print("    sui client new-address ed25519        # x5")
                print("    # fund each address (web faucet at faucet.sui.io,")
                print("    # or manually:  sui client transfer-sui --to <addr> ...)")
                print()
                print("    # then in sealmpcops:")
                print(f"    sealmpcops > spawn-members --use-addresses 0xa,0xb,0xc,0xd,0xe")
                print()
                print("  Or consolidate your coordinator coins first:")
                print(f"    sui client merge-coin --primary-coin <big> --coin-to-merge <small> "
                      "--gas-budget 10000000")

    deadline = time.time() + 6.0
    pending = set(new)
    while pending and time.time() < deadline:
        for nm in list(pending):
            r = http_req(f"http://127.0.0.1:{spawned[nm]['port']}/health", timeout=1)
            if r.get("status") == "ok":
                pending.discard(nm)
        time.sleep(0.15)
    for nm in new:
        if nm in pending:
            err(f"{nm} not responding within 6s")
        else:
            ok(f"{nm} healthy")


def cmd_kill_members(state, args):
    spawned = state.get("spawned", {})
    if not spawned:
        warn("no spawned members"); return
    target = args[0] if args else "all"
    if target == "all":
        for nm, m in list(spawned.items()):
            if kill_pid(m["pid"]): ok(f"killed {nm} (pid={m['pid']})")
            else: dim(f"  {nm} already gone")
            del spawned[nm]
    else:
        if target not in spawned:
            err(f"unknown member: {target}"); return
        kill_pid(spawned[target]["pid"])
        del spawned[target]
        ok(f"killed {target}")
    save_state(state)


def cmd_members(state, args):
    prune_dead_spawned(state, kind="member")
    spawned = state.get("spawned", {})
    configured = cfg.list_members()
    if not spawned and not configured:
        warn("no members. Try: spawn-members 5  or  config add-member ..."); return
    rows = []
    for nm, m in spawned.items():
        h = http_req(f"http://127.0.0.1:{m['port']}/health", timeout=1.5)
        status = "online" if h.get("status") == "ok" else "offline"
        rows.append(("local", nm, f"http://127.0.0.1:{m['port']}",
                     m["address"], status, m.get("sui_fullnode_url", "--")))
    for m in configured:
        if m["name"] in spawned: continue
        h = http_req(f"{m['url']}/health", timeout=1.5) if m.get("url") else {"_error": "no url"}
        status = "online" if h.get("status") == "ok" else "offline"
        rows.append(("remote", m["name"], m.get("url", "--"),
                     m.get("address", "--"), status, m.get("sui_fullnode_url", "--")))
    if JSON_MODE:
        emit_json([{"source": r[0], "name": r[1], "url": r[2], "address": r[3],
                    "status": r[4], "sui_fullnode_url": r[5]} for r in rows]); return
    section("Member nodes")
    print(f"  {'src':<7}{'name':<14}{'url':<28}{'address':<20}{'status':<10}{'fullnode':<28}")
    for src, nm, url, addr, status, fn in rows:
        col = C.GRN if status == "online" else C.RED
        print(f"  {src:<7}{nm:<14}{short(url,26):<28}{short(addr,18):<20}"
              f"{col}{status:<10}{C.R}{short(fn,26):<28}")


# ============================================================================
#                          MEMBER RESOLUTION
# ============================================================================
def resolve_members(state, names_or_addrs):
    """Resolve names/addresses to {name, url, address, coord_key, api_key, sui_fullnode_url}."""
    spawned = state.get("spawned", {})
    configured = {m["name"]: m for m in cfg.list_members()}

    def entry_from_spawned(nm, m):
        return {"name": nm, "url": f"http://127.0.0.1:{m['port']}",
                "address": m["address"], "coord_key": m.get("coord_key", ""),
                "api_key": m.get("api_key", ""),
                "sui_fullnode_url": m.get("sui_fullnode_url", "")}

    def entry_from_configured(nm, m):
        return {"name": nm, "url": m["url"], "address": m["address"],
                "coord_key": m.get("coord_key", ""), "api_key": m.get("api_key", ""),
                "sui_fullnode_url": m.get("sui_fullnode_url", "")}

    out = []
    for s in names_or_addrs:
        if s in spawned:
            out.append(entry_from_spawned(s, spawned[s])); continue
        if s in configured:
            out.append(entry_from_configured(s, configured[s])); continue
        hit = next((nm for nm, m in spawned.items() if m["address"] == s), None)
        if hit:
            out.append(entry_from_spawned(hit, spawned[hit])); continue
        hit = next((nm for nm, m in configured.items() if m.get("address") == s), None)
        if hit:
            out.append(entry_from_configured(hit, configured[hit])); continue
        raise ValueError(f"unknown member: {s}")
    return out


# ============================================================================
#                              DKG ORCHESTRATION
# ============================================================================
def run_dkg(state, cid, version, member_endpoints, threshold, label="fresh"):
    session_id = "sess-" + secrets.token_hex(6)
    n = len(member_endpoints)
    log_dkg(cid, {"kind": "dkg_start", "label": label, "session": session_id,
                  "threshold": threshold, "n": n,
                  "members": [m["name"] for m in member_endpoints]})

    section(f"Phase A -- Registration  ({C.DIM}session {session_id}{C.R})")
    party_records = []
    for i, m in enumerate(member_endpoints, start=1):
        r = http_req(f"{m['url']}/dkg/register", "POST", {
            "session_id": session_id, "committee_id": cid, "version": version,
            "threshold": threshold, "party_id": i, "n": n,
        }, timeout=8, bearer=m.get("coord_key"))
        if is_err(r) or not r.get("ok"):
            log_dkg(cid, {"kind": "phaseA_fail", "member": m["name"], "resp": r})
            raise RuntimeError(f"register failed at {m['name']}: {r}")
        party_records.append({
            "party_id": i, "name": m["name"],
            "address": r["address"], "url": m["url"],
            "server_name": r["server_name"], "ephemeral_pk": r["ephemeral_pk"],
            "sui_fullnode_url": r.get("sui_fullnode_url", m.get("sui_fullnode_url", "")),
            "api_key": m.get("api_key", ""),
            "coord_key": m.get("coord_key", ""),
        })
        print(f"  {C.GRN}OK{C.R} {m['name']:<14} party={i}  pk={short(r['ephemeral_pk'],14)}")
        log_dkg(cid, {"kind": "phaseA_ok", "member": m["name"], "party_id": i})

    section("Phase B -- Share generation & exchange")
    for i, m in enumerate(member_endpoints, start=1):
        r = http_req(f"{m['url']}/dkg/produce-shares", "POST",
                     {"session_id": session_id}, timeout=8, bearer=m.get("coord_key"))
        if is_err(r) or not r.get("ok"):
            log_dkg(cid, {"kind": "phaseB_produce_fail", "member": m["name"], "resp": r})
            raise RuntimeError(f"produce-shares failed at {m['name']}: {r}")
        delivered = 0
        for sh in r["shares"]:
            recip = member_endpoints[sh["to_party"] - 1]
            d = http_req(f"{recip['url']}/dkg/receive-share", "POST", {
                "session_id": session_id, "from_party": r["party_id"],
                "x": sh["x"], "y": sh["y"],
            }, timeout=8, bearer=recip.get("coord_key"))
            if is_err(d) or not d.get("ok"):
                log_dkg(cid, {"kind": "phaseB_route_fail", "from": r["party_id"],
                              "to": sh["to_party"], "resp": d})
                raise RuntimeError(f"route share {r['party_id']}->{sh['to_party']} failed: {d}")
            delivered += 1
        print(f"  {C.GRN}OK{C.R} {m['name']:<14} produced + routed {delivered} shares")
        log_dkg(cid, {"kind": "phaseB_ok", "member": m["name"], "delivered": delivered})

    section("Phase C -- Finalization")
    pk_contribs = []
    for i, m in enumerate(member_endpoints, start=1):
        r = http_req(f"{m['url']}/dkg/finalize", "POST",
                     {"session_id": session_id}, timeout=10, bearer=m.get("coord_key"))
        if is_err(r) or not r.get("ok"):
            log_dkg(cid, {"kind": "phaseC_fail", "member": m["name"], "resp": r})
            raise RuntimeError(f"finalize failed at {m['name']}: {r}")
        pk_contribs.append(r["pk_contribution"])
        print(f"  {C.GRN}OK{C.R} {m['name']:<14} share persisted -> {short(r['share_path'],36)}")
        log_dkg(cid, {"kind": "phaseC_ok", "member": m["name"],
                      "share_path": r["share_path"]})

    committee_pk = hashlib.sha256("|".join(sorted(pk_contribs)).encode()).hexdigest()
    log_dkg(cid, {"kind": "dkg_done", "committee_pubkey": committee_pk})
    return committee_pk, party_records


# ============================================================================
#                          COMMITTEE COMMANDS
# ============================================================================
def parse_kv(args):
    out, pos = {}, []
    i = 0
    while i < len(args):
        a = args[i]
        if a.startswith("--"):
            k = a[2:]
            v = True
            if i + 1 < len(args) and not args[i + 1].startswith("--"):
                v = args[i + 1]; i += 1
            out[k] = v
        else:
            pos.append(a)
        i += 1
    return out, pos


def cmd_create_committee(state, args):
    """create-committee orchestrates the full ceremony.

    Mirrors the per-step seal-committee-cli flow:

      seal-committee-cli            SealMPCOps                    on-chain?
      ----------------------------  --------------------------    --------
      publish-and-init              TX1 + TX2 (auto)              yes
      genkey-and-register           Phase A (off-chain DKG keys
                                     + on-chain register)         yes
      create-message + exchange     Phase B (off-chain only)      no
      process-all-and-propose       Phase C (off-chain finalize
                                     + on-chain propose)          yes

    On-chain orchestration auto-engages when sui is available, members have
    real Sui addresses, and the seal_committee package can be published.
    Use --off-chain to force a pure off-chain run.
    """
    kv, pos = parse_kv(args)
    cfg_doc = cfg.load()
    name = kv.get("name") or f"committee-{secrets.token_hex(3)}"
    threshold = int(kv.get("threshold", 0))
    if not threshold:
        err("--threshold is required"); return
    network = kv.get("network") or cfg_doc["coordinator"].get("default_network", "localnet")
    want_onchain = not bool(kv.get("off-chain"))
    pruned = prune_dead_spawned(state, kind="member")
    if pruned:
        dim(f"  (pruned {len(pruned)} dead member entries: {', '.join(pruned)})")
    spawned = state.get("spawned", {})
    if kv.get("all"):
        member_names = list(spawned.keys())
    elif kv.get("members"):
        member_names = [m.strip() for m in str(kv["members"]).split(",") if m.strip()]
    else:
        err("provide --members a,b,c or --all"); return
    if threshold > len(member_names):
        err(f"threshold {threshold} > members {len(member_names)}"); return
    try:
        members = resolve_members(state, member_names)
    except ValueError as e:
        err(str(e)); return

    # Validate every member has both keys (would otherwise break aggregator auth).
    missing_keys = [m["name"] for m in members if not (m.get("coord_key") and m.get("api_key"))]
    if missing_keys:
        err(f"missing coord_key/api_key for: {', '.join(missing_keys)}.")
        dim("   Spawn local members with `spawn-members N`, or fill keys in `config add-member`.")
        return

    cid = "cmt-" + secrets.token_hex(5)
    info(f"creating committee {C.BOLD}{cid}{C.R}  name={name}  t={threshold}/n={len(members)}  network={network}")
    log_event(cid, {"kind": "create_init", "name": name, "threshold": threshold,
                    "members": [m["name"] for m in members], "network": network})

    # ----- Decide whether to do on-chain orchestration ----------------------
    # A member can transact on-chain only if its address was actually generated
    # via `sui client new-address` (sui_wallet=True). Hex placeholders LOOK like
    # Sui addresses but aren't in any keystore -- register/propose would silently
    # fail for those.
    spawned_view = state.get("spawned", {})
    members_have_sui_wallets = all(
        spawned_view.get(m["name"], {}).get("sui_wallet", False) for m in members
    )
    onchain_eligible = (
        want_onchain and sui_mod.sui_available() and members_have_sui_wallets
    )
    if want_onchain and not onchain_eligible:
        warn("on-chain orchestration skipped "
             f"(sui_binary={sui_mod.sui_available()}, "
             f"all_members_have_sui_wallets={members_have_sui_wallets}). "
             "running off-chain only.")
        if sui_mod.sui_available() and not members_have_sui_wallets:
            dim("   one or more members were spawned without a real Sui wallet "
                "(check `sealmpcops sui doctor` and `members`).")

    section("Pre-flight: health & version checks")
    bad = []
    for m in members:
        h = http_req(f"{m['url']}/health", timeout=2)
        if h.get("status") != "ok":
            bad.append(m["name"]); err(f"  {m['name']} unreachable: {h}")
        else:
            ok(f"  {m['name']} reachable  (fullnode={short(m.get('sui_fullnode_url',''),24)})")
    if bad:
        err(f"aborting: {len(bad)} member(s) unreachable")
        log_event(cid, {"kind": "create_abort", "reason": "preflight_fail", "bad": bad})
        return

    # ----- TX1+TX2: publish-and-init (if on-chain) --------------------------
    onchain_package_id = None
    onchain_committee_obj_id = None
    onchain_upgrade_cap_id = None
    if onchain_eligible:
        section("On-chain: publish seal_committee + init_committee  "
                f"({C.DIM}maps to seal-committee-cli publish-and-init{C.R})")
        seal_repo = pathlib.Path(cfg_doc["coordinator"]["seal_repo_path"]).expanduser()
        if not (seal_repo / "move" / "committee").exists():
            info(f"cloning upstream seal repo -> {seal_repo}")
            r = sui_mod.ensure_seal_repo(seal_repo)
            if not r.get("ok"):
                err(r.get("error") or r.get("msg"))
                log_event(cid, {"kind": "create_abort", "reason": "seal_repo_clone_failed"})
                return
        r = sui_mod.publish_committee(
            seal_repo=seal_repo, threshold=threshold,
            member_addresses=[m["address"] for m in members],
            gas_budget=200_000_000)
        if not r.get("ok"):
            err(f"on-chain publish failed at {r.get('stage')}: {r.get('error')}")
            if r.get("stderr"):
                section("stderr"); dim(r["stderr"])
            if r.get("stdout"):
                section("stdout"); dim(r["stdout"])
            if r.get("hint"):
                section("how to proceed")
                for line in r["hint"].splitlines():
                    print(f"  {line}")
            else:
                verb = r.get("verb") or "publish"
                deps_flag = "--with-unpublished-dependencies " if verb == "test-publish" else ""
                dim("\n   To debug, run the same command outside SealMPCOps:")
                dim(f"     sui client {verb} --json --gas-budget 200000000 "
                    f"{deps_flag}"
                    f"{seal_repo / 'move' / 'committee'}")
            log_event(cid, {"kind": "create_abort",
                            "reason": f"publish_{r.get('stage')}",
                            "details": r.get("error")})
            return
        onchain_package_id       = r["package_id"]
        onchain_committee_obj_id = r["committee_object_id"]
        onchain_upgrade_cap_id   = r["upgrade_cap_id"]
        log_dkg(cid, {"kind": "publish_and_init_done",
                      "package_id": onchain_package_id,
                      "committee_object_id": onchain_committee_obj_id})
        print(f"  {C.GRN}OK{C.R} package_id           {onchain_package_id}")
        print(f"  {C.GRN}OK{C.R} committee_object_id  {onchain_committee_obj_id}")
        print(f"  {C.GRN}OK{C.R} state                Init (awaiting member registrations)")

    # Counters for the on-chain phases (used in the final summary).
    register_ok_count = 0
    propose_ok_count = 0
    onchain_state_after = None
    # The KeyServer object is created by try_finalize() inside the threshold-th
    # propose call. It's attached as a dynamic-object-field on Committee. The
    # @mysten/seal SDK needs THIS object id (not the Committee id) in serverConfigs.
    onchain_key_server_obj_id = None

    # ----- Off-chain DKG (Phase A -> B -> C) -----------------------------------
    try:
        committee_pk, party_records = run_dkg(
            state, cid, version=0, member_endpoints=members,
            threshold=threshold, label="fresh")
    except RuntimeError as e:
        err(f"DKG failed: {e}")
        for m in members:
            http_req(f"{m['url']}/dkg/abort", "POST", {"session_id": "*"},
                     timeout=2, bearer=m.get("coord_key"))
        log_event(cid, {"kind": "create_abort", "reason": str(e)})
        return

    # ----- On-chain register per member (after Phase A) ---------------------
    # Each member daemon signs its own register tx with ITS OWN wallet.
    # The coordinator never has access to the member's private key — works
    # identically for local-demo (shared ~/.sui) and remote (per-operator wallet).
    onchain_state_after = None
    if onchain_eligible and onchain_committee_obj_id:
        section("On-chain: register members  "
                f"({C.DIM}maps to seal-committee-cli genkey-and-register, on-chain side{C.R})")
        register_failures = []
        for pr in party_records:
            r = http_req(f"{pr['url']}/dkg/register-onchain", "POST", {
                "package_id": onchain_package_id,
                "committee_obj_id": onchain_committee_obj_id,
                "enc_pk": bls_mod.enc_pk(),
                "signing_pk": bls_mod.signing_pk(),
                "url": pr["url"], "name": pr["server_name"],
            }, timeout=120, bearer=pr.get("coord_key"))
            if is_err(r) or not r.get("ok"):
                register_failures.append({"member": pr["name"], **r})
                err(f"  {pr['name']}  register failed: {short(str(r.get('error', r)), 80)}")
                continue
            print(f"  {C.GRN}OK{C.R} {pr['name']:<14} register tx={r.get('digest','')}")
            log_dkg(cid, {"kind": "register_onchain_ok", "member": pr["name"],
                          "tx_digest": r.get("digest")})
            register_ok_count += 1
        if register_failures:
            warn(f"{len(register_failures)} on-chain registrations failed -- "
                 "committee can't progress to PostDKG. See `inspect dkg <cid>`.")

    # ----- On-chain propose per member (after Phase C) ----------------------
    if (onchain_eligible and onchain_committee_obj_id
            and party_records and not (onchain_eligible and not onchain_committee_obj_id)):
        section("On-chain: propose  "
                f"({C.DIM}maps to seal-committee-cli process-all-and-propose, on-chain side{C.R})")
        # All members submit the same partial_pks / pk / messages_hash so the
        # contract's consistency checks across approvals pass. The values are
        # placeholder G2 generators because our off-chain DKG isn't BLS -- the
        # ceremony shape is real but the pks are decorative.
        partials = [bls_mod.partial_pk()] * len(party_records)
        committee_pk_onchain = bls_mod.committee_pk()
        # messages_hash: deterministic across members; bind it to off-chain pk
        messages_hash = "0x" + hashlib.sha256(
            (committee_pk + "|" + cid + "|v0").encode()).hexdigest()
        for pr in party_records:
            r = http_req(f"{pr['url']}/dkg/propose-onchain", "POST", {
                "package_id": onchain_package_id,
                "committee_obj_id": onchain_committee_obj_id,
                "partial_pks": partials,
                "pk": committee_pk_onchain,
                "messages_hash": messages_hash,
            }, timeout=120, bearer=pr.get("coord_key"))
            if is_err(r) or not r.get("ok"):
                err(f"  {pr['name']}  propose failed: {short(str(r.get('error', r)), 80)}")
                log_dkg(cid, {"kind": "propose_onchain_fail", "member": pr["name"],
                              "resp": r})
                continue
            print(f"  {C.GRN}OK{C.R} {pr['name']:<14} propose tx={r.get('digest','')}")
            log_dkg(cid, {"kind": "propose_onchain_ok", "member": pr["name"],
                          "tx_digest": r.get("digest")})
            propose_ok_count += 1
            # The threshold-th propose triggers try_finalize() which creates
            # a KeyServer object. Find it in the tx's objectChanges.
            for created in (r.get("created") or []):
                ot = created.get("object_type", "") or ""
                if "::key_server::KeyServer" in ot and not onchain_key_server_obj_id:
                    onchain_key_server_obj_id = created.get("object_id")
                    log_dkg(cid, {"kind": "key_server_created",
                                  "key_server_obj_id": onchain_key_server_obj_id,
                                  "via_tx": r.get("digest"),
                                  "by_member": pr["name"]})
                    info(f"  -> KeyServer object created: {onchain_key_server_obj_id}")

        # Verify on-chain Finalized state
        obj = sui_mod.get_object(onchain_committee_obj_id)
        if obj.get("ok"):
            parsed = sui_mod.parse_committee_state(obj["object"])
            onchain_state_after = parsed.get("state")
            color = C.GRN if onchain_state_after == "Finalized" else C.YEL
            approvals_display = parsed.get('approvals') if parsed.get('approvals') is not None else '?'
            print(f"  {color}* committee state    {onchain_state_after or '?'} "
                  f"(approvals={approvals_display}/{threshold}){C.R}")
            log_dkg(cid, {"kind": "onchain_state_after_propose", **parsed,
                          "raw_object_snippet": str(obj["object"])[:1500]})
            if onchain_state_after is None and os.environ.get("SEALOPS_DEBUG"):
                section("debug: raw committee object JSON")
                dim(json.dumps(obj["object"], indent=2)[:3000])

    # The committee record stores every member's api_key so the aggregator can
    # authenticate. coord_key stays out (coordinator-private).
    doc = {
        "id": cid, "name": name, "threshold": threshold, "n": len(members),
        "version": 0, "committee_pubkey": committee_pk,
        "network": network,
        "onchain_seal_committee_package_id": onchain_package_id,
        "onchain_upgrade_cap_id": onchain_upgrade_cap_id,
        "onchain_committee_object_id": onchain_committee_obj_id,
        "onchain_key_server_object_id": onchain_key_server_obj_id,
        "onchain_state_at_create": onchain_state_after,
        "created_at": now_iso(), "status": "active",
        "members": [
            {"party_id": p["party_id"], "name": p["name"], "address": p["address"],
             "url": p["url"], "server_name": p["server_name"],
             "sui_fullnode_url": p.get("sui_fullnode_url", ""),
             "api_key": p.get("api_key", "")}
            for p in party_records
        ],
        "history": [{"version": 0, "kind": "fresh", "at": now_iso(),
                     "pubkey": committee_pk,
                     "onchain_committee_object_id": onchain_committee_obj_id}],
        "bound_aggregators": [],
    }
    write_committee(cid, doc)
    state["committees"][cid] = {"name": name, "version": 0, "n": len(members),
                                "threshold": threshold, "status": "active",
                                "network": network}
    save_state(state)
    log_event(cid, {"kind": "create_done", "version": 0, "pubkey": committee_pk})
    # Summary: distinguish off-chain success from full success.
    if onchain_eligible and onchain_committee_obj_id:
        fully_finalized = (
            register_ok_count == len(party_records)
            and propose_ok_count == len(party_records)
            and onchain_state_after == "Finalized"
        )
        header_color = C.GRN if fully_finalized else C.YEL
        header_label = "live" if fully_finalized else "off-chain DKG only"
        section(f"Committee {C.BOLD}{cid}{C.R} {header_color}{header_label}{C.R}")
    else:
        section(f"Committee {C.BOLD}{cid}{C.R} live  (off-chain only)")
    print(f"  name                {name}")
    print(f"  network             {network}")
    print(f"  threshold           {threshold} of {len(members)}")
    print(f"  off-chain pubkey    {short(committee_pk, 24)}")
    print(f"  members             {', '.join(m['name'] for m in members)}")
    print(f"  state dir           {committee_dir(cid)}")
    if onchain_committee_obj_id:
        st_color = (C.GRN if onchain_state_after == "Finalized"
                    else C.YEL if onchain_state_after else C.RED)
        print(f"  on-chain package    {onchain_package_id}")
        print(f"  on-chain committee  {onchain_committee_obj_id}")
        print(f"  on-chain KeyServer  {onchain_key_server_obj_id or '(not finalized)'}")
        print(f"  on-chain state      {st_color}{onchain_state_after or '?'}{C.R}")
        print(f"  on-chain register   {register_ok_count}/{len(party_records)} succeeded")
        print(f"  on-chain propose    {propose_ok_count}/{len(party_records)} succeeded")
        print(f"  explorer            https://suiscan.xyz/{network}/object/{onchain_committee_obj_id}")
        if onchain_state_after != "Finalized":
            warn("On-chain Committee object is published but did NOT reach Finalized.")
            dim("  See `inspect dkg <cid>` for per-member tx errors.")
    else:
        dim("  on-chain            off-chain only "
            "(run without --off-chain when sui is configured)")
    info(f"next: deploy an aggregator -> `aggregator deploy --committee {cid} --use-for-test`")


def cmd_committees(state, args):
    if not state.get("committees"):
        warn("no committees yet. Try: create-committee --threshold 3 --all"); return
    rows = []
    for cid, meta in state["committees"].items():
        rows.append((cid, meta["name"], meta["threshold"], meta["n"],
                     meta["version"], meta.get("status", "active"),
                     meta.get("network", "?")))
    if JSON_MODE:
        emit_json([{"id": r[0], "name": r[1], "threshold": r[2], "n": r[3],
                    "version": r[4], "status": r[5], "network": r[6]} for r in rows]); return
    section("Committees")
    print(f"  {'id':<22}{'name':<22}{'t/n':<8}{'version':<10}{'network':<12}{'status':<10}")
    for cid, name, t, n, v, s, nw in rows:
        col = C.GRN if s == "active" else C.YEL
        print(f"  {cid:<22}{name[:20]:<22}{f'{t}/{n}':<8}V{v:<9}{nw:<12}{col}{s:<10}{C.R}")


def cmd_inspect(state, args):
    if not args:
        err("usage: inspect [committee|dkg|member|aggregator|events] <target>"); return
    kind, *rest = args
    if kind == "committee":
        if not rest: err("inspect committee <id>"); return
        doc = load_committee(rest[0])
        if not doc: err(f"unknown committee: {rest[0]}"); return

        # Live on-chain state when published
        onchain_live = None
        oid = doc.get("onchain_committee_object_id")
        if oid and sui_mod.sui_available():
            obj = sui_mod.get_object(oid)
            if obj.get("ok"):
                onchain_live = sui_mod.parse_committee_state(obj["object"])

        if JSON_MODE:
            sanitized = json.loads(json.dumps(doc))
            for m in sanitized.get("members", []):
                m.pop("api_key", None)
            sanitized["onchain_live_state"] = onchain_live
            emit_json(sanitized); return
        section(f"Committee {doc['id']}")
        for k in ["name", "threshold", "n", "version", "status",
                  "committee_pubkey", "network", "created_at"]:
            print(f"  {k:<32}{doc.get(k)}")
        # On-chain block
        if doc.get("onchain_committee_object_id"):
            print(f"\n  {C.BOLD}On-chain{C.R}")
            for k, label in [
                ("onchain_seal_committee_package_id", "package_id"),
                ("onchain_committee_object_id",       "committee_object_id"),
                ("onchain_upgrade_cap_id",            "upgrade_cap_id"),
            ]:
                v = doc.get(k)
                print(f"    {label:<24}{v if v else '--'}")
            if onchain_live:
                color = (C.GRN if onchain_live.get("state") == "Finalized"
                         else C.YEL if onchain_live.get("state") == "PostDKG"
                         else C.CYAN)
                print(f"    {'live state':<24}{color}{onchain_live.get('state')}{C.R}")
                print(f"    {'registered':<24}{onchain_live.get('registered')}/{doc['n']}")
                print(f"    {'approvals':<24}{onchain_live.get('approvals')}/{doc['threshold']}")
            else:
                print(f"    {'live state':<24}{C.DIM}(sui binary needed to query){C.R}")
        print(f"\n  {'bound_aggregators':<32}{doc.get('bound_aggregators') or '--'}")
        print(f"  {'members':<32}")
        for m in doc["members"]:
            print(f"    {m['party_id']:>2}. {m['name']:<14} "
                  f"{short(m['address'],14)}  {m['url']}  "
                  f"api_key={short(m.get('api_key',''),12)}")
        print(f"  {'history':<32}")
        for h in doc["history"]:
            print(f"    V{h['version']:<3} {h['kind']:<14} {h['at']}  pk={short(h.get('pubkey',''),14)}")
    elif kind == "dkg":
        if not rest: err("inspect dkg <id>"); return
        p = committee_dir(rest[0]) / "dkg.jsonl"
        if not p.exists(): err("no dkg log"); return
        for line in p.read_text().splitlines():
            ent = json.loads(line)
            print(f"  {C.DIM}{ent['ts']}{C.R}  {ent['kind']:<22} "
                  f"{C.DIM}{json.dumps({k:v for k,v in ent.items() if k not in ('ts','kind')})}{C.R}")
    elif kind == "events":
        if not rest: err("inspect events <id>"); return
        p = committee_dir(rest[0]) / "events.jsonl"
        if not p.exists(): err("no events"); return
        for line in p.read_text().splitlines():
            ent = json.loads(line)
            print(f"  {C.DIM}{ent['ts']}{C.R}  {ent['kind']:<18} "
                  f"{C.DIM}{json.dumps({k:v for k,v in ent.items() if k not in ('ts','kind')})}{C.R}")
    elif kind == "member":
        if not rest: err("inspect member <name>"); return
        try:
            target = resolve_members(state, [rest[0]])[0]
        except ValueError as e:
            err(str(e)); return
        info_ = http_req(f"{target['url']}/info", timeout=2)
        if JSON_MODE: emit_json({"info": info_}); return
        section(f"Member {rest[0]}")
        if not is_err(info_):
            for k in ["name", "address", "version", "sui_fullnode_url"]:
                print(f"  {k:<22}{info_.get(k)}")
            print(f"  {'committees':<22}{len(info_.get('committees', []))}")
            for c in info_["committees"]:
                print(f"    {c['id']}  V{c['version']}  party={c['party_id']}  t={c['threshold']}/n={c['n']}")
            stats = info_.get("seal_stats", {})
            print(f"  {'seal_stats':<22}fetch_partial calls={stats.get('fetch_partial_calls', 0)}")
        else:
            err(f"unreachable: {info_}")
    elif kind == "aggregator":
        if not rest: err("inspect aggregator <name>"); return
        nm = rest[0]
        sp = state.get("aggregators_spawned", {}).get(nm)
        if not sp:
            err(f"unknown aggregator: {nm}"); return
        info_ = http_req(f"http://127.0.0.1:{sp['port']}/info", timeout=2)
        if JSON_MODE: emit_json(info_); return
        section(f"Aggregator {nm}")
        for k in ["name", "port", "started", "committee_id", "committee_version",
                  "threshold", "n"]:
            print(f"  {k:<22}{info_.get(k)}")
        print(f"  {'stats':<22}{info_.get('stats')}")
        routing = info_.get("routing", {})
        print(f"  {'routing':<22}{len(routing)} entries")
        for pid, r in sorted(routing.items(), key=lambda x: int(x[0])):
            print(f"    party {pid}  {r.get('server_name'):<14} {r.get('url')}")
    else:
        err(f"unknown inspect kind: {kind}")


def cmd_health(state, args):
    if not args: err("usage: health <committee-id>"); return
    doc = load_committee(args[0])
    if not doc: err(f"unknown committee: {args[0]}"); return
    section(f"Committee {doc['id']}  ({doc['threshold']}/{doc['n']})")
    online = 0
    for m in doc["members"]:
        start = time.time()
        r = http_req(f"{m['url']}/health", timeout=2)
        ms = int((time.time() - start) * 1000)
        if r.get("status") == "ok":
            online += 1
            print(f"  {C.GRN}* online {C.R}  {m['name']:<14}  {ms:>4}ms  {m['url']}")
        else:
            print(f"  {C.RED}* offline{C.R}  {m['name']:<14}  ----  {r.get('msg', r.get('_error'))}")
    if online >= doc["threshold"]:
        ok(f"quorum healthy ({online}/{doc['n']} online, threshold {doc['threshold']})")
    else:
        err(f"BELOW THRESHOLD: {online}/{doc['n']} online < {doc['threshold']}")


def _notify_bound_aggregators(state, doc):
    """Best-effort reload of aggregators bound to this committee."""
    spawned_aggs = state.get("aggregators_spawned", {})
    cid = doc["id"]
    bound = [name for name, a in spawned_aggs.items() if a.get("committee_id") == cid]
    if not bound:
        return
    info(f"reloading {len(bound)} bound aggregator(s): {', '.join(bound)}")
    for nm in bound:
        a = spawned_aggs[nm]
        r = http_req(f"http://127.0.0.1:{a['port']}/admin/reload",
                     "POST", {}, timeout=4, bearer=a["coord_key"])
        if r.get("ok"):
            d = r.get("diff", {})
            ok(f"  {nm} reloaded  +{d.get('added')}  -{d.get('removed')}")
        else:
            warn(f"  {nm} reload failed: {r}")


def cmd_add_member(state, args):
    if len(args) < 2: err("usage: add-member <committee-id> <member-name>"); return
    cid, name = args[0], args[1]
    doc = load_committee(cid)
    if not doc: err(f"unknown committee: {cid}"); return
    if any(m["name"] == name for m in doc["members"]):
        err(f"{name} already in committee"); return
    try:
        resolve_members(state, [name])
    except ValueError as e:
        err(str(e)); return
    new_names = [m["name"] for m in doc["members"]] + [name]
    do_rotation(state, doc, new_names, kind="add_member", label=f"add {name}")


def cmd_remove_member(state, args):
    if len(args) < 2: err("usage: remove-member <committee-id> <member-name>"); return
    cid, name = args[0], args[1]
    doc = load_committee(cid)
    if not doc: err(f"unknown committee: {cid}"); return
    if not any(m["name"] == name for m in doc["members"]):
        err(f"{name} not in committee"); return
    new = [m["name"] for m in doc["members"] if m["name"] != name]
    if len(new) < doc["threshold"]:
        err(f"removing {name} would leave {len(new)} < threshold {doc['threshold']}")
        return
    do_rotation(state, doc, new, kind="remove_member", label=f"remove {name}")


def cmd_rotate(state, args):
    if not args: err("usage: rotate <committee-id> [--threshold T] [--members ...]"); return
    kv, pos = parse_kv(args)
    cid = pos[0] if pos else None
    if not cid: err("committee id required"); return
    doc = load_committee(cid)
    if not doc: err(f"unknown committee: {cid}"); return
    new_names = ([m.strip() for m in str(kv["members"]).split(",")]
                 if kv.get("members") else [m["name"] for m in doc["members"]])
    new_t = int(kv.get("threshold", doc["threshold"]))
    do_rotation(state, doc, new_names, new_threshold=new_t,
                kind="rotate", label="rotate")


def do_rotation(state, doc, new_member_names, new_threshold=None, kind="rotate", label=""):
    new_threshold = new_threshold or doc["threshold"]
    continuing = [m for m in doc["members"] if m["name"] in new_member_names]
    if len(continuing) < doc["threshold"]:
        err(f"continuing members {len(continuing)} < current threshold {doc['threshold']}")
        log_event(doc["id"], {"kind": "rotation_abort",
                              "reason": "continuing_below_threshold",
                              "continuing": [m["name"] for m in continuing]})
        return
    try:
        members = resolve_members(state, new_member_names)
    except ValueError as e:
        err(str(e)); return
    missing_keys = [m["name"] for m in members if not (m.get("coord_key") and m.get("api_key"))]
    if missing_keys:
        err(f"missing coord_key/api_key for: {', '.join(missing_keys)}"); return
    new_version = doc["version"] + 1
    info(f"rotation {C.BOLD}{doc['id']}{C.R} V{doc['version']} -> V{new_version} ({label})")
    info(f"  continuing: {len(continuing)}/{doc['n']}  "
         f"new: {len(members)-len(continuing)}  threshold: {new_threshold}/{len(members)}")
    log_event(doc["id"], {"kind": "rotation_start", "from_version": doc["version"],
                          "to_version": new_version, "threshold": new_threshold,
                          "members": new_member_names})
    try:
        new_pk, party_records = run_dkg(
            state, doc["id"], new_version, members, new_threshold, label=kind)
    except RuntimeError as e:
        err(f"rotation DKG failed: {e}")
        log_event(doc["id"], {"kind": "rotation_abort", "reason": str(e)})
        return

    # ----- On-chain rotation phases ---------------------------------------
    # Eligible when sui binary is available, the old committee was published
    # on-chain, and every NEW member has a real Sui wallet address.
    old_package_id     = doc.get("onchain_seal_committee_package_id")
    old_committee_id   = doc.get("onchain_committee_object_id")
    old_key_server_id  = doc.get("onchain_key_server_object_id")
    new_committee_id   = None
    rot_register_ok    = 0
    rot_propose_ok     = 0
    rot_state_after    = None
    onchain_rot_eligible = (
        sui_mod.sui_available() and old_package_id and old_committee_id
        and all(m.get("address", "").startswith("0x") and len(m["address"]) >= 42
                for m in members)
    )

    if onchain_rot_eligible:
        # ---- TX1: init_rotation, signed by a CONTINUING member -----------
        section(f"On-chain: init_rotation  "
                f"({C.DIM}signed by a continuing member; "
                f"creates new Committee in State::Init{C.R})")
        initiator_party = next(
            (pr for pr in party_records
             if any(c["name"] == pr["name"] for c in continuing)), None)
        if initiator_party is None:
            err("no continuing member found to sign init_rotation"); return
        r = http_req(f"{initiator_party['url']}/dkg/init-rotation-onchain", "POST", {
            "package_id": old_package_id,
            "old_committee_obj_id": old_committee_id,
            "threshold": new_threshold,
            "member_addresses": [m["address"] for m in members],
        }, timeout=120, bearer=initiator_party.get("coord_key"))
        if is_err(r) or not r.get("ok"):
            err(f"init_rotation failed via {initiator_party['name']}: "
                f"{short(str(r.get('error', r)), 200)}")
            log_event(doc["id"], {"kind": "rotation_abort",
                                  "reason": "init_rotation_failed", "resp": str(r)[:500]})
            return
        for created in (r.get("created") or []):
            ot = created.get("object_type", "") or ""
            if "seal_committee::Committee" in ot:
                new_committee_id = created.get("object_id"); break
        if not new_committee_id:
            err("init_rotation succeeded but no new Committee object found in objectChanges")
            log_event(doc["id"], {"kind": "rotation_abort",
                                  "reason": "no_new_committee_id", "resp": str(r)[:500]})
            return
        print(f"  {C.GRN}OK{C.R} new committee_object_id  {new_committee_id}")
        print(f"  {C.GRN}OK{C.R} signed by                {initiator_party['name']} "
              f"({short(initiator_party['address'], 18)})")
        print(f"  {C.GRN}OK{C.R} tx                       {r.get('digest','')}")
        log_dkg(doc["id"], {"kind": "init_rotation_ok",
                            "new_committee_obj_id": new_committee_id,
                            "by_member": initiator_party["name"],
                            "tx_digest": r.get("digest")})

        # ---- Phase A on-chain: each NEW member registers on the new committee ---
        section("On-chain: register members on new committee")
        for pr in party_records:
            rr = http_req(f"{pr['url']}/dkg/register-onchain", "POST", {
                "package_id": old_package_id,
                "committee_obj_id": new_committee_id,
                "enc_pk": bls_mod.enc_pk(),
                "signing_pk": bls_mod.signing_pk(),
                "url": pr["url"], "name": pr["server_name"],
            }, timeout=120, bearer=pr.get("coord_key"))
            if is_err(rr) or not rr.get("ok"):
                err(f"  {pr['name']}  register failed: {short(str(rr.get('error', rr)), 80)}")
                log_dkg(doc["id"], {"kind": "rotation_register_fail",
                                    "member": pr["name"], "resp": str(rr)[:500]})
                continue
            print(f"  {C.GRN}OK{C.R} {pr['name']:<14} register tx={rr.get('digest','')}")
            log_dkg(doc["id"], {"kind": "rotation_register_ok",
                                "member": pr["name"], "tx_digest": rr.get("digest")})
            rot_register_ok += 1

        # ---- Phase C on-chain: each member calls propose_for_rotation ---------
        section("On-chain: propose_for_rotation  "
                f"({C.DIM}Nth call destroys old committee + transfers KeyServer{C.R})")
        partials = [bls_mod.partial_pk()] * len(party_records)
        messages_hash = "0x" + hashlib.sha256(
            (new_pk + "|" + doc["id"] + f"|v{new_version}|rotation").encode()
        ).hexdigest()
        for pr in party_records:
            rr = http_req(f"{pr['url']}/dkg/propose-rotation-onchain", "POST", {
                "package_id": old_package_id,
                "new_committee_obj_id": new_committee_id,
                "partial_pks": partials,
                "messages_hash": messages_hash,
                "old_committee_obj_id": old_committee_id,
            }, timeout=120, bearer=pr.get("coord_key"))
            if is_err(rr) or not rr.get("ok"):
                err(f"  {pr['name']}  propose_for_rotation failed: "
                    f"{short(str(rr.get('error', rr)), 80)}")
                log_dkg(doc["id"], {"kind": "rotation_propose_fail",
                                    "member": pr["name"], "resp": str(rr)[:500]})
                continue
            print(f"  {C.GRN}OK{C.R} {pr['name']:<14} propose tx={rr.get('digest','')}")
            log_dkg(doc["id"], {"kind": "rotation_propose_ok",
                                "member": pr["name"], "tx_digest": rr.get("digest")})
            rot_propose_ok += 1

        # ---- Verify Finalized state on new committee --------------------------
        obj = sui_mod.get_object(new_committee_id)
        if obj.get("ok"):
            parsed = sui_mod.parse_committee_state(obj["object"])
            rot_state_after = parsed.get("state")
            color = C.GRN if rot_state_after == "Finalized" else C.YEL
            print(f"  {color}* new committee state    {rot_state_after or '?'} "
                  f"(approvals={parsed.get('approvals')}/{len(party_records)}){C.R}")
            log_dkg(doc["id"], {"kind": "rotation_state_after_propose", **parsed})

    # ----- Persist updated committee.json ---------------------------------
    doc["version"] = new_version
    doc["threshold"] = new_threshold
    doc["n"] = len(members)
    doc["committee_pubkey"] = new_pk
    doc["members"] = [
        {"party_id": p["party_id"], "name": p["name"], "address": p["address"],
         "url": p["url"], "server_name": p["server_name"],
         "sui_fullnode_url": p.get("sui_fullnode_url", ""),
         "api_key": p.get("api_key", ""),
         "coord_key": p.get("coord_key", "")} for p in party_records
    ]
    if new_committee_id:
        # Committee object id changes per rotation; KeyServer object id
        # is preserved by the contract (moved as a DOF to the new committee).
        doc["onchain_committee_object_id"] = new_committee_id
        doc["onchain_committee_object_history"] = (
            doc.get("onchain_committee_object_history") or []
        ) + [{"version": doc["version"], "committee_object_id": old_committee_id}]
    history_entry = {"version": new_version, "kind": kind, "at": now_iso(),
                     "pubkey": new_pk, "label": label}
    if new_committee_id:
        history_entry["onchain_new_committee_object_id"] = new_committee_id
        history_entry["onchain_register_ok"] = rot_register_ok
        history_entry["onchain_propose_ok"] = rot_propose_ok
        history_entry["onchain_state_after"] = rot_state_after
    doc["history"].append(history_entry)
    write_committee(doc["id"], doc)
    state["committees"][doc["id"]] = {
        "name": doc["name"], "version": new_version, "n": doc["n"],
        "threshold": new_threshold, "status": "active",
        "network": doc.get("network"),
    }
    save_state(state)
    log_event(doc["id"], {"kind": "rotation_done", "version": new_version,
                          "pubkey": new_pk,
                          "new_committee_obj_id": new_committee_id,
                          "key_server_obj_id_preserved": old_key_server_id})
    if new_committee_id and rot_state_after == "Finalized":
        ok(f"rotation complete -- {doc['id']} now V{new_version}")
        print(f"  new committee_object_id  {new_committee_id}")
        print(f"  key_server (unchanged)   {old_key_server_id}")
    elif new_committee_id:
        warn(f"rotation V{new_version}: on-chain committee exists but did NOT reach Finalized")
        print(f"  new committee_object_id  {new_committee_id}")
        print(f"  on-chain register        {rot_register_ok}/{len(party_records)} succeeded")
        print(f"  on-chain propose         {rot_propose_ok}/{len(party_records)} succeeded")
    else:
        ok(f"off-chain rotation complete -- {doc['id']} now V{new_version}")
    _notify_bound_aggregators(state, doc)


def cmd_verify_reconstruct(state, args):
    if not args: err("usage: verify-reconstruct <committee-id>"); return
    doc = load_committee(args[0])
    if not doc: err(f"unknown committee: {args[0]}"); return
    warn("DEMO-ONLY: exposes raw share material. Do not run against production.")
    t = doc["threshold"]
    # we need the coord_key for each member -- get them from spawned/configured
    def kf(name):
        try: return resolve_members(state, [name])[0].get("coord_key")
        except ValueError: return None
    shares = []
    for m in doc["members"][:t]:
        r = http_req(f"{m['url']}/admin/reveal-share", "POST",
                     {"committee_id": doc["id"], "version": doc["version"]},
                     timeout=3, bearer=kf(m["name"]))
        if is_err(r) or "y" not in r:
            err(f"{m['name']} did not return share: {r}"); return
        shares.append((int(r["x"]), int(r["y"])))
        print(f"  collected share from {m['name']:<14} x={r['x']}")
    secret = shamir_reconstruct(shares)
    print(f"\n  reconstructed master secret (hex): {hex(secret)[:34]}...")
    if len(doc["members"]) > t:
        alt = []
        for m in doc["members"][-t:]:
            r = http_req(f"{m['url']}/admin/reveal-share", "POST",
                         {"committee_id": doc["id"], "version": doc["version"]},
                         timeout=3, bearer=kf(m["name"]))
            alt.append((int(r["x"]), int(r["y"])))
        if shamir_reconstruct(alt) == secret:
            ok("two different t-subsets reconstruct the SAME secret -- DKG consistent")
        else:
            err("inconsistency: different subsets reconstructed different secrets")
    else:
        ok(f"reconstructed from t={t} shares (n==t, no alt subset)")


# ============================================================================
#                              AGGREGATOR COMMANDS
# ============================================================================
def cmd_aggregator(state, args):
    """aggregator deploy|update|remove|list"""
    if not args:
        err("usage: aggregator [deploy|update|remove|list] ..."); return
    sub, *rest = args
    if sub == "deploy":
        _agg_deploy(state, rest)
    elif sub == "update":
        _agg_update(state, rest)
    elif sub == "remove":
        _agg_remove(state, rest)
    elif sub == "list":
        _agg_list(state, rest)
    elif sub == "use-for-test":
        _agg_use_for_test(state, rest)
    else:
        err(f"unknown aggregator subcommand: {sub}")


def _agg_deploy(state, args):
    """aggregator deploy --committee <cid> [--port N] [--name X] [--use-for-test]"""
    kv, _ = parse_kv(args)
    cid = kv.get("committee")
    if not cid:
        err("--committee <cid> required"); return
    doc = load_committee(cid)
    if not doc:
        err(f"unknown committee: {cid}"); return
    if any(not m.get("api_key") for m in doc["members"]):
        err("committee members missing api_keys -- aggregator cannot route. "
            "Re-create the committee from spawned members or configure api_keys."); return

    spawned = state.setdefault("aggregators_spawned", {})
    port = int(kv["port"]) if "port" in kv and isinstance(kv["port"], str) else free_port(DEFAULT_AGGREGATOR_PORT_BASE)
    name = kv.get("name") if isinstance(kv.get("name"), str) else f"agg-{port}"
    if name in spawned:
        err(f"aggregator already running: {name}"); return
    sd = AGGREGATORS_DIR / name
    sd.mkdir(parents=True, exist_ok=True)
    coord_key = new_key("ck")
    p = subprocess.Popen(
        [sys.executable, "-m", "sealops", "aggregator-daemon",
         "--port", str(port), "--name", name,
         "--committee-path", str(committee_path(cid)),
         "--state-dir", str(sd),
         "--coord-key", coord_key],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    spawned[name] = {
        "port": port, "pid": p.pid, "committee_id": cid,
        "state_dir": str(sd), "started": now_iso(),
        "coord_key": coord_key,
        "url": f"http://127.0.0.1:{port}",
    }
    save_state(state)
    deadline = time.time() + 5
    while time.time() < deadline:
        h = http_req(f"http://127.0.0.1:{port}/health", timeout=1)
        if h.get("status") == "ok": break
        time.sleep(0.15)
    info(f"deploying aggregator {C.BOLD}{name}{C.R} port={port} pid={p.pid} -> committee {cid}")
    if h.get("status") == "ok":
        ok(f"{name} healthy")
    else:
        err(f"{name} not responding")
    # Bind in committee doc
    if name not in (doc.get("bound_aggregators") or []):
        doc["bound_aggregators"] = (doc.get("bound_aggregators") or []) + [name]
        write_committee(cid, doc)
    log_event(cid, {"kind": "aggregator_deployed", "aggregator": name, "port": port})
    if kv.get("use-for-test"):
        cfg.set_aggregator_url_for_test(f"http://127.0.0.1:{port}", cid)
        ok(f"set as `sealmpcops test-local` target")


def _agg_update(state, args):
    """aggregator update <name>"""
    if not args:
        err("usage: aggregator update <name>"); return
    nm = args[0]
    sp = state.get("aggregators_spawned", {}).get(nm)
    if not sp:
        err(f"unknown aggregator: {nm}"); return
    r = http_req(f"http://127.0.0.1:{sp['port']}/admin/reload",
                 "POST", {}, timeout=4, bearer=sp["coord_key"])
    if r.get("ok"):
        d = r.get("diff", {})
        ok(f"reloaded {nm}: added={d.get('added')}, removed={d.get('removed')}, "
           f"version={d.get('version')}")
    else:
        err(f"reload failed: {r}")


def _agg_remove(state, args):
    if not args: err("usage: aggregator remove <name>"); return
    nm = args[0]
    sp = state.get("aggregators_spawned", {}).get(nm)
    if not sp:
        err(f"unknown aggregator: {nm}"); return
    kill_pid(sp["pid"])
    cid = sp.get("committee_id")
    if cid:
        doc = load_committee(cid) or {}
        if doc.get("bound_aggregators"):
            doc["bound_aggregators"] = [b for b in doc["bound_aggregators"] if b != nm]
            write_committee(cid, doc)
        log_event(cid, {"kind": "aggregator_removed", "aggregator": nm})
    del state["aggregators_spawned"][nm]
    save_state(state)
    ok(f"removed aggregator {nm}")


def _agg_list(state, args):
    sp = state.get("aggregators_spawned", {})
    if not sp:
        warn("no aggregators spawned"); return
    rows = []
    for nm, a in sp.items():
        h = http_req(f"http://127.0.0.1:{a['port']}/health", timeout=1)
        status = "online" if h.get("status") == "ok" else "offline"
        info_ = http_req(f"http://127.0.0.1:{a['port']}/info", timeout=1)
        rows.append({"name": nm, "port": a["port"], "pid": a["pid"],
                     "committee_id": a["committee_id"],
                     "committee_version": info_.get("committee_version") if not is_err(info_) else None,
                     "n": info_.get("n") if not is_err(info_) else None,
                     "threshold": info_.get("threshold") if not is_err(info_) else None,
                     "stats": info_.get("stats") if not is_err(info_) else None,
                     "status": status})
    if JSON_MODE: emit_json(rows); return
    section("Aggregators")
    print(f"  {'name':<14}{'port':<7}{'committee':<22}{'V':<5}{'t/n':<7}{'requests':<10}{'status':<10}")
    for r in rows:
        col = C.GRN if r["status"] == "online" else C.RED
        reqs = (r["stats"] or {}).get("requests", "?")
        tn = f"{r['threshold']}/{r['n']}" if r["threshold"] else "?"
        print(f"  {r['name']:<14}{r['port']:<7}{r['committee_id']:<22}V{r['committee_version']!s:<4}"
              f"{tn:<7}{reqs!s:<10}{col}{r['status']:<10}{C.R}")


def _agg_use_for_test(state, args):
    if not args: err("usage: aggregator use-for-test <name>"); return
    nm = args[0]
    sp = state.get("aggregators_spawned", {}).get(nm)
    if not sp:
        err(f"unknown aggregator: {nm}"); return
    cfg.set_aggregator_url_for_test(f"http://127.0.0.1:{sp['port']}", sp["committee_id"])
    ok(f"will route `sealmpcops test-local` to {nm}")


# ============================================================================
#                          SUI COMMANDS
# ============================================================================
def cmd_sui(state, args):
    """sui status|doctor|spawn-localnet|ensure-seal-repo|publish-committee|package-digest"""
    if not args:
        err("usage: sui [status|doctor|spawn-localnet|ensure-seal-repo|"
            "publish-committee|package-digest] ..."); return
    sub, *rest = args
    cfg_doc = cfg.load()
    seal_repo = pathlib.Path(cfg_doc["coordinator"]["seal_repo_path"]).expanduser()

    if sub == "doctor":
        d = sui_mod.doctor()
        if JSON_MODE: emit_json(d); return
        section("Sui readiness check")
        for k in ("installed", "binary", "version", "active_env", "active_address",
                  "default_fullnode", "gas_coins", "gas_nanos", "faucet_reachable"):
            if k in d:
                v = d[k]
                color = ""
                if k == "installed" and not v: color = C.RED
                if k == "faucet_reachable" and not v: color = C.YEL
                if k == "active_address" and not v: color = C.RED
                print(f"  {k:<22}{color}{v}{C.R}")
        print(f"  {'seal_repo_path':<22}{seal_repo}")
        print(f"  {'seal_repo_cloned':<22}{(seal_repo / '.git').exists()}")
        if d.get("active_env") == "localnet" and not d.get("faucet_reachable"):
            warn("localnet faucet not reachable at http://127.0.0.1:9123 -- "
                 "restart with: sui start --force-regenesis --with-faucet")
        return

    if sub == "status":
        s = sui_mod.status()
        s["seal_repo_path"] = str(seal_repo)
        s["seal_repo_cloned"] = (seal_repo / ".git").exists()
        if JSON_MODE: emit_json(s); return
        section("Sui CLI")
        for k, v in s.items():
            print(f"  {k:<22}{v}")
    elif sub == "spawn-localnet":
        if not sui_mod.sui_available():
            err(sui_mod.SUI_INSTALL_HINT); return
        log = HOME / "sui-localnet.log"
        p = sui_mod.spawn_localnet(log_path=log)
        ok(f"sui localnet started pid={p.pid}  log={log}")
        info("fullnode at http://127.0.0.1:9000")
    elif sub == "ensure-seal-repo":
        info(f"ensuring {seal_repo}")
        r = sui_mod.ensure_seal_repo(seal_repo)
        if r.get("ok"):
            ok(f"{r['msg']}  at {r['path']}")
        else:
            err(r.get("error") or r.get("msg"))
    elif sub == "publish-committee":
        _sui_publish_committee(state, rest, seal_repo)
    elif sub == "package-digest":
        r = sui_mod.package_digest(seal_repo=seal_repo)
        if r.get("ok"):
            ok(f"digest = {r['digest']}  modules={r.get('modules_count')}")
        else:
            err(r.get("error"))
    else:
        err(f"unknown sui subcommand: {sub}")


def _sui_publish_committee(state, args, seal_repo):
    """Orchestrate the real seal-committee-cli publish-and-init flow.

    Maps to seal-committee-cli `publish-and-init`: publishes upstream
    move/committee package, then calls init_committee(UpgradeCap, threshold,
    members) and persists the resulting Committee object ID onto committee.json.
    """
    kv, pos = parse_kv(args)
    cid = kv.get("committee") or (pos[0] if pos else None)
    if not cid:
        err("--committee <cid> required"); return
    doc = load_committee(cid)
    if not doc:
        err(f"unknown committee: {cid}"); return
    if not sui_mod.sui_available():
        err(sui_mod.SUI_INSTALL_HINT); return

    if not (seal_repo / "move" / "committee").exists():
        info("seal repo not present; cloning upstream MystenLabs/seal...")
        r = sui_mod.ensure_seal_repo(seal_repo)
        if not r.get("ok"):
            err(r.get("error") or r.get("msg")); return

    addrs = [m["address"] for m in doc["members"]]
    gas = int(kv.get("gas-budget", 200_000_000))
    info(f"TX1  publish upstream seal_committee  ({seal_repo / 'move' / 'committee'})")
    info(f"TX2  call init_committee(UpgradeCap, threshold={doc['threshold']}, "
         f"members=[{len(addrs)}])")
    r = sui_mod.publish_committee(seal_repo=seal_repo, threshold=doc["threshold"],
                                  member_addresses=addrs, gas_budget=gas)
    if not r.get("ok"):
        err(f"{r.get('stage')}: {r.get('error')}")
        if r.get("stderr"): dim(r["stderr"])
        return
    doc["onchain_seal_committee_package_id"] = r["package_id"]
    doc["onchain_upgrade_cap_id"]            = r["upgrade_cap_id"]
    doc["onchain_committee_object_id"]       = r["committee_object_id"]
    doc["history"].append({
        "version": doc["version"], "kind": "publish_committee",
        "at": now_iso(), "package_id": r["package_id"],
        "committee_object_id": r["committee_object_id"],
    })
    write_committee(cid, doc)
    log_event(cid, {"kind": "publish_committee_done",
                    "package_id": r["package_id"],
                    "committee_object_id": r["committee_object_id"]})
    section("Published on-chain")
    print(f"  package_id              {r['package_id']}")
    print(f"  upgrade_cap_id          {r['upgrade_cap_id']}")
    print(f"  committee_object_id     {r['committee_object_id']}")
    info("next: members run `genkey-and-register` (Phase A). For local demo, "
         "this is orchestrated by the coordinator inside `create-committee`.")


# ============================================================================
#                              CONFIG COMMANDS
# ============================================================================
def cmd_config(state, args):
    if not args:
        err("usage: config [init|show|add-member|remove-member|path] ...")
        return
    sub, *rest = args
    if sub == "init":
        path = cfg.init_config(overwrite="--force" in rest)
        ok(f"wrote {path}")
    elif sub == "show":
        doc = cfg.load()
        if JSON_MODE:
            sanitized = json.loads(json.dumps(doc))
            for m in sanitized.get("members", []):
                m["api_key"] = short(m.get("api_key", ""), 8)
                m["coord_key"] = short(m.get("coord_key", ""), 8)
            emit_json(sanitized); return
        section("Coordinator")
        for k, v in (doc.get("coordinator") or {}).items():
            print(f"  {k:<28}{v}")
        section(f"Members ({len(doc.get('members') or [])})")
        for m in doc.get("members") or []:
            print(f"  {m['name']:<14} {m.get('url','--'):<36} {short(m.get('address','--'),16)}  "
                  f"api={short(m.get('api_key',''),10)}  fullnode={short(m.get('sui_fullnode_url',''),28)}")
        section(f"Aggregators ({len(doc.get('aggregators') or [])})")
        for a in doc.get("aggregators") or []:
            print(f"  {a['name']:<14} {a.get('url',''):<28} {a.get('committee_id','')}")
        section("test-local target")
        st = doc.get("seal_test") or {}
        for k in ("aggregator_url", "committee_id"):
            print(f"  {k:<22}{st.get(k) or '(not set)'}")
    elif sub == "add-member":
        kv, pos = parse_kv(rest)
        if not pos:
            err("usage: config add-member <name> --url ... --address ... "
                "[--region ...] [--coord-key ...] [--api-key ...] [--sui-fullnode-url ...]")
            return
        try:
            cfg.add_member(pos[0],
                           url=kv.get("url"), address=kv.get("address"),
                           region=kv.get("region"),
                           description=kv.get("description"),
                           coord_key=kv.get("coord-key"),
                           api_key=kv.get("api-key"),
                           sui_fullnode_url=kv.get("sui-fullnode-url"))
            ok(f"added {pos[0]}")
        except (ValueError, TypeError) as e:
            err(str(e))
    elif sub == "remove-member":
        if not rest: err("usage: config remove-member <name>"); return
        try: cfg.remove_member(rest[0]); ok(f"removed {rest[0]}")
        except ValueError as e: err(str(e))
    elif sub == "path":
        print(cfg.CONFIG_PATH)
    else:
        err(f"unknown config subcommand: {sub}")


# ============================================================================
#                              TEST COMMAND
# ============================================================================
def cmd_test_local(state, args):
    """test-local -- bypass SDK, hit aggregator /v1/fetch_key directly.

    Verifies the aggregator -> member fan-out works end-to-end at the wire
    level (auth, routing, partial-response combine). Independent of the
    @mysten/seal SDK so it works regardless of on-chain state.
    """
    kv, _ = parse_kv(args)
    cfg_doc = cfg.load()
    st = cfg_doc["seal_test"]
    agg_url = kv.get("aggregator") or st.get("aggregator_url")
    cid     = kv.get("committee") or st.get("committee_id")
    if not agg_url or not cid:
        err("no aggregator/committee configured.\n"
            "   Run: aggregator deploy --committee <cid> --use-for-test\n"
            "   Or:  test-local --aggregator http://... --committee <cid>")
        return
    ident = kv.get("id") if isinstance(kv.get("id"), str) else "0x" + secrets.token_hex(16)
    pkg   = kv.get("package-id") if isinstance(kv.get("package-id"), str) else \
            "0x0000000000000000000000000000000000000000000000000000000000000001"
    info(f"client -> aggregator {agg_url} -> committee {cid}")
    body = {"req_id": "req-" + secrets.token_hex(4),
            "package_id": pkg, "id": ident, "tx_bytes": ""}
    r = http_req(f"{agg_url}/v1/fetch_key", "POST", body, timeout=8)
    if JSON_MODE: emit_json(r); return
    if r.get("ok"):
        ok("aggregator returned combined response from members")
        for k in ["committee_id", "committee_version", "threshold",
                  "parties_used", "combined_key_hex"]:
            print(f"  {k:<22}{r.get(k)}")
        if r.get("errors_during_fanout"):
            warn(f"  {len(r['errors_during_fanout'])} member error(s) (still met threshold)")
    else:
        err(f"aggregator failed: {r.get('msg', r.get('_error'))}")
        if r.get("got") is not None:
            print(f"  got              {r['got']}")
            print(f"  needed           {r.get('needed')}")
        per_errs = r.get("errors") or []
        if per_errs:
            section("per-member errors from aggregator")
            for e in per_errs:
                pid = e.get("party_id", "?")
                code = e.get("code", "?")
                msg = e.get("msg", "")
                print(f"  party={pid}  code={code}  msg={msg}")


# ============================================================================
#                              OTHER COMMANDS
# ============================================================================
def cmd_upgrade(state, args):
    """upgrade approve|reject|authorize|reset -- mirrors seal-committee-cli."""
    if not args:
        err("usage: upgrade [approve|reject|authorize|reset|digest] --committee <cid> [--digest 0x...]")
        return
    sub, *rest = args
    kv, _ = parse_kv(rest)
    cid = kv.get("committee")
    if not cid:
        err("--committee <cid> required"); return
    doc = load_committee(cid)
    if not doc:
        err(f"unknown committee: {cid}"); return
    if not sui_mod.sui_available():
        err(sui_mod.SUI_INSTALL_HINT); return
    pkg = doc.get("onchain_seal_committee_package_id")
    ks  = doc.get("onchain_committee_object_id")
    if not pkg or not ks:
        err("committee is not on-chain yet. Run `sui publish-committee --committee <cid>` first.")
        return
    cfg_doc = cfg.load()
    seal_repo = pathlib.Path(cfg_doc["coordinator"]["seal_repo_path"]).expanduser()

    if sub == "digest":
        r = sui_mod.package_digest(seal_repo=seal_repo)
        (ok if r.get("ok") else err)(f"digest = {r.get('digest', r.get('error'))}")
        return
    fn = {
        "approve":   "approve_upgrade",
        "reject":    "reject_upgrade",
        "authorize": "authorize_and_upgrade",
        "reset":     "reset_proposal",
    }.get(sub)
    if not fn:
        err(f"unknown upgrade subcommand: {sub}"); return
    extra = []
    if sub in ("approve", "authorize"):
        digest = kv.get("digest")
        if not digest:
            err("--digest 0x... required for approve/authorize "
                "(get one via `sealmpcops upgrade digest --committee <cid>`)"); return
        extra = [digest]
    info(f"calling seal_committee::{fn}(key_server={short(ks,14)}, ...)")
    r = sui_mod.upgrade_call(function=fn, package_id=pkg, key_server_id=ks,
                             extra_args=extra)
    if r.get("ok"):
        ok(f"upgrade {sub} tx digest={r.get('digest')}")
        log_event(cid, {"kind": f"upgrade_{sub}", "tx_digest": r.get("digest")})
    else:
        err(r.get("error"))
        if r.get("stderr"): dim(r["stderr"])


def cmd_status(state, args):
    spawned = state.get("spawned", {})
    aggs = state.get("aggregators_spawned", {})
    committees = state.get("committees", {})
    configured = cfg.list_members()
    if JSON_MODE:
        emit_json({"state_dir": str(HOME),
                   "spawned_members": len(spawned),
                   "configured_members": len(configured),
                   "aggregators_spawned": len(aggs),
                   "committees": len(committees)})
        return
    section("SealMPCOps status")
    print(f"  state dir           {HOME}")
    print(f"  config              {cfg.CONFIG_PATH if cfg.CONFIG_PATH.exists() else '(none)'}")
    print(f"  spawned members     {len(spawned)}")
    print(f"  configured members  {len(configured)}")
    print(f"  aggregators         {len(aggs)}")
    print(f"  committees          {len(committees)}")
    if committees:
        for cid, c in committees.items():
            print(f"    {cid}  {c['name']:<22}  {c['threshold']}/{c['n']}  V{c['version']}  ({c.get('network','?')})")
    sui = sui_mod.status()
    print(f"  sui binary          {'yes' if sui.get('installed') else 'no'}"
          + (f"  ({sui['version']})" if sui.get('version') else ""))


# ============================================================================
#                              REPL LOOP
# ============================================================================
_IN_REPL = False

COMMANDS = {
    "spawn-members":      cmd_spawn_members,
    "members":            cmd_members,
    "kill-members":       cmd_kill_members,
    "create-committee":   cmd_create_committee,
    "committees":         cmd_committees,
    "inspect":            cmd_inspect,
    "health":             cmd_health,
    "add-member":         cmd_add_member,
    "remove-member":      cmd_remove_member,
    "rotate":             cmd_rotate,
    "verify-reconstruct": cmd_verify_reconstruct,
    "aggregator":         cmd_aggregator,
    "aggregators":        lambda state, args: _agg_list(state, args),
    "sui":                cmd_sui,
    "upgrade":            cmd_upgrade,
    "config":             cmd_config,
    "test-local":         cmd_test_local,
    "status":             cmd_status,
}

HELP_TEXT = f"""
{C.BOLD}SealMPCOps -- Seal MPC committee coordinator on Sui{C.R}

Mirrors the step-by-step flow of {C.DIM}MystenLabs/seal/crates/seal-committee-cli{C.R}
(publish-and-init, genkey-and-register, create-message, process-all-and-propose,
upgrade voting) but orchestrates all member-side phases via this REPL.

{C.BOLD}Members{C.R}
  spawn-members N [--fullnode-url URL]      spawn N local member daemons (demo only)
  members                                   list local + configured members
  kill-members [name|all]                   stop spawned members

{C.BOLD}Committees{C.R}  {C.DIM}(maps to publish-and-init + genkey-and-register + create-message + process-all-and-propose){C.R}
  create-committee --threshold T --members a,b,c|--all [--name X] [--network NET] [--off-chain]
                                            orchestrates full ceremony:
                                            on-chain publish + init_committee,
                                            off-chain DKG Phase A/B/C,
                                            on-chain register + propose,
                                            verifies Finalized state.
                                            (--off-chain skips chain steps)
  committees                                list committees
  add-member <cid> <member>                 rotation that adds a member
  remove-member <cid> <member>              rotation that removes a member
  rotate <cid> [--threshold T] [--members ...]
  health <cid>                              ping members; check quorum
  inspect committee <cid>                   full committee state
  inspect dkg <cid>                         DKG ceremony log
  inspect events <cid>                      operational event log
  inspect member <name>                     query a member daemon
  inspect aggregator <name>                 query an aggregator daemon
  verify-reconstruct <cid>                  DEMO-ONLY: pull t shares, prove DKG math

{C.BOLD}Aggregators{C.R}  {C.DIM}(consumer-side: clients -> aggregator -> t members){C.R}
  aggregator deploy --committee <cid> [--port N] [--name X] [--use-for-test]
  aggregator update <name>                  re-sync committee config + api keys
  aggregator remove <name>                  stop + unbind
  aggregator list
  aggregator use-for-test <name>            point `test-local` at this aggregator

{C.BOLD}Sui on-chain{C.R}  {C.DIM}(maps to seal-committee-cli's onchain operations){C.R}
  sui status                                check `sui` binary + active env
  sui spawn-localnet                        run `sui start --force-regenesis`
  sui ensure-seal-repo                      clone/update MystenLabs/seal locally
  sui publish-committee --committee <cid>   publish upstream seal_committee +
                                            call init_committee(UpgradeCap, t, members)
                                            and persist Committee object ID
  sui package-digest                        digest of upstream seal_committee build

{C.BOLD}Upgrade voting{C.R}  {C.DIM}(maps to approve/reject/authorize/reset in seal-committee-cli){C.R}
  upgrade digest --committee <cid>
  upgrade approve   --committee <cid> --digest 0x...
  upgrade reject    --committee <cid>
  upgrade authorize --committee <cid> --digest 0x...
  upgrade reset     --committee <cid>

{C.BOLD}Config{C.R}
  config init | show | path
  config add-member <name> --url ... --address ... [--coord-key ...] [--api-key ...] [--sui-fullnode-url ...]
  config remove-member <name>

{C.BOLD}Test{C.R}
  test-local [--aggregator URL] [--committee CID]
                                            client -> aggregator -> t members
                                            verifies wire-level fan-out + combine

{C.BOLD}Meta{C.R}
  status                                    quick overview
  help, ?                                   this help
  exit, quit, ^D                            leave REPL
  --json (any one-shot)                     structured output for agent consumption
"""


def banner():
    print(f"{C.BOLD}{C.CYAN}SealMPCOps{C.R}{C.DIM} -- Seal MPC committee coordinator on Sui{C.R}")
    print(f"{C.DIM} state dir: {HOME}{C.R}")
    print(f"{C.DIM} type {C.R}help{C.DIM} for commands, {C.R}exit{C.DIM} to quit{C.R}")


def repl():
    global _IN_REPL
    _IN_REPL = True
    ensure_dirs()
    # Prune dead entries at startup so a fresh REPL has a clean view.
    _startup_state = load_state()
    n_m = len(prune_dead_spawned(_startup_state, kind="member"))
    n_a = len(prune_dead_spawned(_startup_state, kind="aggregator"))
    if n_m or n_a:
        info(f"pruned {n_m} dead member + {n_a} dead aggregator entries from prior session")
    try:
        import readline
        histfile = HOME / "history"
        try: readline.read_history_file(str(histfile))
        except Exception: pass
        atexit.register(lambda: readline.write_history_file(str(histfile)))

        # macOS ships Python linked against libedit, which speaks a different
        # init syntax than GNU readline. Detect and use the right binding.
        if "libedit" in (getattr(readline, "__doc__", "") or ""):
            readline.parse_and_bind("bind ^I rl_complete")
        else:
            readline.parse_and_bind("tab: complete")
        readline.set_completer_delims(" \t\n")

        # Context-aware completion. Subcommands of `aggregator`, `sui`, etc.;
        # known committee IDs after `health`/`rotate`/etc.; member names where
        # they apply; aggregator names where they apply.
        SUBCOMMANDS = {
            "aggregator": ["deploy", "update", "remove", "list", "use-for-test"],
            "sui":        ["status", "doctor", "spawn-localnet", "ensure-seal-repo",
                           "publish-committee", "package-digest"],
            "upgrade":    ["digest", "approve", "reject", "authorize", "reset"],
            "config":     ["init", "show", "path", "add-member", "remove-member"],
            "inspect":    ["committee", "dkg", "events", "member", "aggregator"],
        }
        # 2nd-word slot expects a committee ID:
        CMDS_TAKE_CID = {"health", "rotate", "verify-reconstruct",
                         "add-member", "remove-member"}
        # 2nd-word slot expects a member name:
        CMDS_TAKE_MEMBER = {"kill-members"}
        # `inspect <kind> <target>` -- target type depends on kind:
        INSPECT_TARGET_KIND = {
            "committee": "cid", "dkg": "cid", "events": "cid",
            "member": "member", "aggregator": "aggregator",
        }

        def _arg_candidates(slot_kind):
            try:
                s = load_state()
            except Exception:
                s = {}
            if slot_kind == "cid":
                return list(s.get("committees", {}).keys())
            if slot_kind == "member":
                return (list(s.get("spawned", {}).keys())
                        + [m["name"] for m in (cfg.list_members() or [])
                           if "name" in m])
            if slot_kind == "aggregator":
                return list(s.get("aggregators_spawned", {}).keys())
            return []

        def completer(text, idx):
            try:
                line = readline.get_line_buffer()
                cursor = readline.get_begidx()
                before = line[:cursor]
                words = before.split()
                # Are we currently typing a new word (after whitespace)?
                completing_new_word = before == "" or before.endswith(" ")
                word_index = len(words) if completing_new_word else len(words) - 1

                if word_index == 0:
                    opts = sorted(set(list(COMMANDS.keys()) + ["help", "exit", "quit"]))
                elif word_index == 1:
                    cmd = words[0]
                    if cmd in SUBCOMMANDS:
                        opts = SUBCOMMANDS[cmd]
                    elif cmd in CMDS_TAKE_CID:
                        opts = _arg_candidates("cid")
                    elif cmd in CMDS_TAKE_MEMBER:
                        opts = _arg_candidates("member") + ["all"]
                    else:
                        opts = []
                elif word_index == 2:
                    cmd, sub = words[0], words[1]
                    # add-member / remove-member 3rd word = member name
                    if cmd in ("add-member", "remove-member"):
                        opts = _arg_candidates("member")
                    # inspect <kind> <target>
                    elif cmd == "inspect" and sub in INSPECT_TARGET_KIND:
                        opts = _arg_candidates(INSPECT_TARGET_KIND[sub])
                    # aggregator update/remove/use-for-test <aggregator-name>
                    elif cmd == "aggregator" and sub in ("update", "remove", "use-for-test"):
                        opts = _arg_candidates("aggregator")
                    else:
                        opts = []
                else:
                    opts = []

                matches = [o for o in opts if o.startswith(text)]
                return matches[idx] if idx < len(matches) else None
            except Exception:
                return None

        readline.set_completer(completer)
    except Exception:
        pass
    banner()
    while True:
        try:
            line = input(f"{C.BOLD}{C.CYAN}sealmpcops{C.R} > ").strip()
        except (EOFError, KeyboardInterrupt):
            print(); break
        if not line: continue
        if line in ("exit", "quit"): break
        if line in ("help", "?", "h"): print(HELP_TEXT); continue
        try:
            parts = shlex.split(line)
        except ValueError as e:
            err(f"parse: {e}"); continue
        cmd, args = parts[0], parts[1:]
        fn = COMMANDS.get(cmd)
        if not fn:
            err(f"unknown command: {cmd} (try `help`)"); continue
        state = load_state()
        try:
            fn(state, args)
        except Exception as e:
            err(f"{cmd}: {e}")
            if os.environ.get("SEALOPS_DEBUG"):
                traceback.print_exc()
    state = load_state()
    if state.get("spawned") or state.get("aggregators_spawned"):
        try:
            r = input("kill spawned daemons (members + aggregators)? [Y/n] ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            r = ""
        if r in ("", "y", "yes"):
            for nm in list(state.get("aggregators_spawned", {})):
                _agg_remove(state, [nm])
            cmd_kill_members(state, ["all"])
    print(f"{C.DIM}bye.{C.R}")


# ============================================================================
#                               ENTRYPOINT
# ============================================================================
def main():
    global JSON_MODE
    argv = sys.argv[1:]
    if "--json" in argv:
        JSON_MODE = True
        argv = [a for a in argv if a != "--json"]

    if argv and argv[0] == "member":
        ap = argparse.ArgumentParser()
        ap.add_argument("--port", type=int, required=True)
        ap.add_argument("--name", required=True)
        ap.add_argument("--addr", required=True)
        ap.add_argument("--state-dir", required=True)
        ap.add_argument("--coord-key", required=True)
        ap.add_argument("--api-key", required=True)
        ap.add_argument("--sui-fullnode-url", default="https://fullnode.testnet.sui.io:443")
        ap.add_argument("--bind", default="127.0.0.1",
                        help="bind address (0.0.0.0 to accept remote connections)")
        ap.add_argument("--sui-config-dir", default=None,
                        help="path to a sui config dir holding this member's wallet "
                             "(default: inherit ~/.sui from environment)")
        ap.add_argument("--sui-active-address", default=None,
                        help="address in the wallet to sign register/propose with "
                             "(default: whatever's active in --sui-config-dir)")
        a = ap.parse_args(argv[1:])
        run_member(a.port, a.name, a.addr, a.state_dir,
                   a.coord_key, a.api_key, a.sui_fullnode_url, bind=a.bind,
                   sui_config_dir=a.sui_config_dir,
                   sui_active_address=a.sui_active_address)
        return
    if argv and argv[0] == "aggregator-daemon":
        ap = argparse.ArgumentParser()
        ap.add_argument("--port", type=int, required=True)
        ap.add_argument("--name", required=True)
        ap.add_argument("--committee-path", required=True)
        ap.add_argument("--state-dir", required=True)
        ap.add_argument("--coord-key", required=True)
        ap.add_argument("--bind", default="127.0.0.1")
        a = ap.parse_args(argv[1:])
        aggregator_mod.run_aggregator(port=a.port, name=a.name,
                                      committee_path=a.committee_path,
                                      state_dir=a.state_dir,
                                      coord_key=a.coord_key, bind=a.bind)
        return
    if argv and argv[0] in ("-h", "--help", "help"):
        print(HELP_TEXT); return
    if argv:
        ensure_dirs()
        state = load_state()
        cmd, args = argv[0], argv[1:]
        fn = COMMANDS.get(cmd)
        if not fn:
            err(f"unknown command: {cmd}"); sys.exit(1)
        fn(state, args)
        return
    repl()


if __name__ == "__main__":
    main()
