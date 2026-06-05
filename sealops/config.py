"""SealMPCOps configuration file (~/.sealops/config.toml).

Stores remote member endpoints and Seal SDK test settings. Read via tomllib
(stdlib in Python 3.11+). Written by a tiny in-house serializer because tomli-w
is not stdlib and we want zero runtime deps.

Schema:

    [coordinator]
    state_dir = "~/.sealops"

    [[members]]
    name = "mysten-prod"
    url = "https://keysrv.mysten.io"
    address = "0x..."
    region = "us-west"            # optional
    description = "..."           # optional
    coord_key = "ck_..."          # set when configuring a remote member
    api_key   = "ak_..."          # set when configuring a remote member
    sui_fullnode_url = "https://fullnode.testnet.sui.io:443"

    [seal_test]
    # Populated by `aggregator deploy --use-for-test`; used by `test-local`.
    aggregator_url = ""
    committee_id   = ""
"""

from __future__ import annotations

import os
import pathlib
from typing import Any

# Prefer stdlib tomllib (3.11+); fall back to our minimal parser for 3.9/3.10.
try:
    import tomllib  # type: ignore[import-not-found]
except ImportError:
    tomllib = None  # type: ignore[assignment]


# --------------------------------------------------------------------------
# Tiny TOML reader for our limited schema (tables, array-of-tables, strings,
# ints, bools, simple lists). Used only when stdlib tomllib is unavailable.
# --------------------------------------------------------------------------
class _TOMLDecodeError(Exception):
    pass


def _parse_value(s: str) -> Any:
    s = s.strip()
    if s == "true":  return True
    if s == "false": return False
    if s.startswith('"') and s.endswith('"'):
        return s[1:-1].replace('\\"', '"').replace("\\\\", "\\").replace("\\n", "\n")
    if s.startswith("[") and s.endswith("]"):
        inner = s[1:-1].strip()
        if not inner: return []
        return [_parse_value(p) for p in _split_top_level(inner)]
    if s.startswith("{") and s.endswith("}"):
        inner = s[1:-1].strip()
        if not inner: return {}
        out = {}
        for kv in _split_top_level(inner):
            k, _, v = kv.partition("=")
            out[k.strip()] = _parse_value(v)
        return out
    try: return int(s)
    except ValueError: pass
    try: return float(s)
    except ValueError: pass
    return s


def _split_top_level(s: str) -> list[str]:
    parts, cur, depth, in_str = [], [], 0, False
    i = 0
    while i < len(s):
        ch = s[i]
        if ch == '"' and (i == 0 or s[i-1] != "\\"):
            in_str = not in_str
        if not in_str and ch in "[{": depth += 1
        if not in_str and ch in "]}": depth -= 1
        if ch == "," and depth == 0 and not in_str:
            parts.append("".join(cur).strip()); cur = []
        else:
            cur.append(ch)
        i += 1
    if cur: parts.append("".join(cur).strip())
    return parts


def _mini_toml_load(text: str) -> dict:
    doc: dict[str, Any] = {}
    current: dict[str, Any] = doc
    for raw in text.splitlines():
        line = raw
        # strip trailing comments (naïve -- fine for our config)
        # don't strip inside quoted strings: handle by simple check
        if "#" in line and '"' not in line.split("#", 1)[0]:
            line = line.split("#", 1)[0]
        line = line.strip()
        if not line: continue
        if line.startswith("[[") and line.endswith("]]"):
            path = line[2:-2].strip().split(".")
            obj = doc
            for p in path[:-1]:
                obj = obj.setdefault(p, {})
            arr = obj.setdefault(path[-1], [])
            new: dict[str, Any] = {}
            arr.append(new)
            current = new
            continue
        if line.startswith("[") and line.endswith("]"):
            path = line[1:-1].strip().split(".")
            obj = doc
            for p in path:
                obj = obj.setdefault(p, {})
            current = obj
            continue
        if "=" in line:
            k, _, v = line.partition("=")
            current[k.strip()] = _parse_value(v.strip())
            continue
        raise _TOMLDecodeError(f"bad line: {raw!r}")
    return doc


def _toml_load_file(path: pathlib.Path) -> dict:
    if tomllib is not None:
        with open(path, "rb") as f:
            return tomllib.load(f)
    return _mini_toml_load(path.read_text())


DEFAULT_HOME = pathlib.Path(os.environ.get("SEALOPS_HOME", "~/.sealops")).expanduser()
CONFIG_PATH = DEFAULT_HOME / "config.toml"

DEFAULT_CONFIG: dict[str, Any] = {
    "coordinator": {
        "state_dir": str(DEFAULT_HOME),
        "default_sui_fullnode_url": "https://fullnode.testnet.sui.io:443",
        "default_network": "localnet",
        # Where to clone https://github.com/MystenLabs/seal so we can publish
        # the *real* seal_committee Move package instead of a divergent stub.
        "seal_repo_path": str(DEFAULT_HOME / "seal-repo"),
    },
    "members": [],
    "aggregators": [],
    "seal_test": {
        "network": "testnet",
        "fullnode_url": "https://fullnode.testnet.sui.io:443",
        "threshold": 2,
        "plaintext": "hello sealops",
        "verify_key_servers": False,
        # Sui object IDs of Seal key servers (committee object IDs in MPC mode).
        "key_servers": [],
        # Optional: target an aggregator + committee directly for local testing
        # via `sealops test-local`. Filled by `aggregator deploy`.
        "aggregator_url": "",
        "committee_id": "",
    },
}

DEFAULT_TEMPLATE = """\
# ~/.sealops/config.toml -- coordinator configuration
#
# This file declares the member nodes, aggregator endpoints, and Seal SDK test
# settings used by the coordinator. Edit by hand or use the `sealops config ...`
# subcommands.

[coordinator]
state_dir = "~/.sealops"
default_sui_fullnode_url = "https://fullnode.testnet.sui.io:443"
default_network = "localnet"   # localnet | devnet | testnet | mainnet
seal_repo_path = "~/.sealops/seal-repo"

# ---------- member nodes ---------------------------------------------------
# Each Seal MPC member key server. The coordinator authenticates to the
# member's DKG / admin endpoints with `coord_key`; the aggregator authenticates
# to the member's /seal/* endpoints with `api_key`. Both keys are generated
# by `spawn-members` for the local demo; for remote operators, add them here.
#
# [[members]]
# name = "mysten-prod"
# url = "https://keysrv.mysten.io"
# address = "0x1111..."
# region = "us-west"
# coord_key = "ck_..."         # coordinator authentication key
# api_key = "ak_..."           # aggregator authentication key
# sui_fullnode_url = "https://fullnode.mainnet.sui.io:443"

# ---------- aggregators ----------------------------------------------------
# Aggregator endpoints bound to a committee. Created by `aggregator deploy`.
#
# [[aggregators]]
# name = "demo-agg-1"
# url = "http://127.0.0.1:9300"
# committee_id = "cmt-..."
# pid = 12345                  # populated when locally spawned
# state_dir = "/Users/.../.sealops/aggregators/demo-agg-1"

# ---------- test-local settings --------------------------------------------
# `sealops test-local` hits an aggregator's /v1/fetch_key directly over plain
# HTTP. Both fields are set automatically by `aggregator deploy --use-for-test`.
[seal_test]
aggregator_url = ""
committee_id  = ""
"""


def ensure_home() -> pathlib.Path:
    DEFAULT_HOME.mkdir(parents=True, exist_ok=True)
    return DEFAULT_HOME


def init_config(overwrite: bool = False) -> pathlib.Path:
    ensure_home()
    if CONFIG_PATH.exists() and not overwrite:
        return CONFIG_PATH
    CONFIG_PATH.write_text(DEFAULT_TEMPLATE)
    return CONFIG_PATH


def load() -> dict[str, Any]:
    if not CONFIG_PATH.exists():
        return DEFAULT_CONFIG.copy()
    try:
        doc = _toml_load_file(CONFIG_PATH)
    except Exception as e:
        raise RuntimeError(f"config parse error in {CONFIG_PATH}: {e}")
    # merge with defaults so missing sections don't crash callers
    merged = {**DEFAULT_CONFIG, **doc}
    # Keep only the fields we know about — strips stale entries (e.g. old
    # SDK-test fields like key_servers, network, threshold) that older configs
    # may still carry from before the SDK-test surface was removed.
    known_seal_test = set(DEFAULT_CONFIG["seal_test"].keys())
    user_seal_test = {k: v for k, v in (doc.get("seal_test") or {}).items()
                      if k in known_seal_test}
    merged["seal_test"] = {**DEFAULT_CONFIG["seal_test"], **user_seal_test}
    merged["coordinator"] = {**DEFAULT_CONFIG["coordinator"], **(doc.get("coordinator") or {})}
    merged["members"] = doc.get("members") or []
    merged["aggregators"] = doc.get("aggregators") or []
    return merged


# --------------------------------------------------------------------------
# Tiny TOML writer for the subset we need: top-level table + array-of-tables.
# --------------------------------------------------------------------------
def _toml_value(v: Any) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return str(v)
    if isinstance(v, str):
        esc = v.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")
        return f'"{esc}"'
    if isinstance(v, list):
        return "[" + ", ".join(_toml_value(x) for x in v) + "]"
    if isinstance(v, dict):
        # inline table: { key = value, key2 = value2 }
        parts = [f"{k} = {_toml_value(val)}" for k, val in v.items()]
        return "{ " + ", ".join(parts) + " }"
    if v is None:
        return '""'
    raise TypeError(f"unsupported toml value type: {type(v)}")


def dump(doc: dict[str, Any]) -> str:
    out: list[str] = []
    out.append("[coordinator]")
    for k, v in (doc.get("coordinator") or {}).items():
        out.append(f"{k} = {_toml_value(v)}")
    out.append("")
    for m in (doc.get("members") or []):
        out.append("[[members]]")
        for k, v in m.items():
            out.append(f"{k} = {_toml_value(v)}")
        out.append("")
    for a in (doc.get("aggregators") or []):
        out.append("[[aggregators]]")
        for k, v in a.items():
            out.append(f"{k} = {_toml_value(v)}")
        out.append("")
    out.append("[seal_test]")
    st = doc.get("seal_test") or {}
    for k, v in st.items():
        out.append(f"{k} = {_toml_value(v)}")
    out.append("")
    return "\n".join(out).rstrip() + "\n"


def save(doc: dict[str, Any]) -> pathlib.Path:
    ensure_home()
    tmp = CONFIG_PATH.with_suffix(".toml.tmp")
    tmp.write_text(dump(doc))
    tmp.replace(CONFIG_PATH)
    return CONFIG_PATH


# --------------------------------------------------------------------------
# Mutators (called by CLI subcommands)
# --------------------------------------------------------------------------
def add_member(name: str, *, url: str, address: str,
               region: str | None = None, description: str | None = None,
               coord_key: str | None = None, api_key: str | None = None,
               sui_fullnode_url: str | None = None) -> None:
    doc = load()
    if any(m.get("name") == name for m in doc["members"]):
        raise ValueError(f"member already configured: {name}")
    entry: dict[str, Any] = {"name": name, "url": url, "address": address}
    if region:           entry["region"] = region
    if description:      entry["description"] = description
    if coord_key:        entry["coord_key"] = coord_key
    if api_key:          entry["api_key"] = api_key
    if sui_fullnode_url: entry["sui_fullnode_url"] = sui_fullnode_url
    doc["members"].append(entry)
    save(doc)


def remove_member(name: str) -> None:
    doc = load()
    before = len(doc["members"])
    doc["members"] = [m for m in doc["members"] if m.get("name") != name]
    if len(doc["members"]) == before:
        raise ValueError(f"no such member: {name}")
    save(doc)


def list_members() -> list[dict[str, Any]]:
    return load()["members"]


def get_member(name: str) -> dict[str, Any] | None:
    return next((m for m in list_members() if m.get("name") == name), None)


def list_aggregators() -> list[dict[str, Any]]:
    return load().get("aggregators") or []


def add_aggregator(entry: dict[str, Any]) -> None:
    doc = load()
    aggs = doc.get("aggregators") or []
    if any(a.get("name") == entry["name"] for a in aggs):
        raise ValueError(f"aggregator already configured: {entry['name']}")
    aggs.append(entry)
    doc["aggregators"] = aggs
    save(doc)


def remove_aggregator(name: str) -> None:
    doc = load()
    aggs = doc.get("aggregators") or []
    before = len(aggs)
    aggs = [a for a in aggs if a.get("name") != name]
    if len(aggs) == before:
        raise ValueError(f"no such aggregator: {name}")
    doc["aggregators"] = aggs
    save(doc)


def set_aggregator_url_for_test(url: str, committee_id: str) -> None:
    doc = load()
    doc["seal_test"]["aggregator_url"] = url
    doc["seal_test"]["committee_id"] = committee_id
    save(doc)
