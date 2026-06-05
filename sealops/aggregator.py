"""SealMPCOps aggregator daemon.

Reads a committee.json snapshot at startup, exposes the client-facing
`/v1/fetch_key` endpoint, fans out partial-key requests to t members of the
committee using each member's API key, combines partial responses, and
returns the combined result.

Run by the coordinator as a child process:

    sealops aggregator-daemon \\
        --port 9300 \\
        --name demo-agg-1 \\
        --committee-path ~/.sealops/committees/cmt-xxx/committee.json \\
        --state-dir ~/.sealops/aggregators/demo-agg-1 \\
        --coord-key ck_...    # for /admin endpoints

Endpoints:
    GET  /health                     liveness
    GET  /info                       aggregator metadata
    GET  /committee                  aggregator's current view (sanitised -- no API keys)
    POST /v1/fetch_key               client-facing: returns combined partial responses
    POST /admin/reload               coordinator-facing: re-read committee.json, surface diff

Auth model:
    /v1/*       -- public (client-facing). Real Seal aggregators front this with
                  rate limiting + optional client auth. Out of scope for prototype.
    /admin/*    -- requires Authorization: Bearer <coord_key>

The crypto used to "combine" partial responses is intentionally toy: we XOR
the partial-share commitments together. The wire shape (fan-out, threshold,
per-member API auth, response combining) is real.
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import http.server
import json
import os
import pathlib
import socket
import socketserver
import sys
import threading
import time
import traceback
import urllib.error
import urllib.request


def _now() -> str:
    return datetime.datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")


def _http(url: str, *, method: str = "GET", body=None, headers=None, timeout: float = 5.0):
    data = json.dumps(body).encode() if body is not None else None
    h = {"Content-Type": "application/json"}
    if headers:
        h.update(headers)
    req = urllib.request.Request(url, data=data, method=method, headers=h)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode()), None
    except urllib.error.HTTPError as e:
        try:    payload = json.loads(e.read().decode())
        except Exception: payload = {"raw": "<non-json>"}
        return None, {"code": e.code, "msg": payload.get("error") or str(e)}
    except (urllib.error.URLError, socket.timeout, ConnectionError) as e:
        return None, {"code": "net", "msg": str(e)}


def run_aggregator(*, port: int, name: str, committee_path: str,
                   state_dir: str, coord_key: str,
                   bind: str = "127.0.0.1") -> None:
    cpath = pathlib.Path(committee_path)
    sd = pathlib.Path(state_dir)
    sd.mkdir(parents=True, exist_ok=True)

    def load_committee() -> dict:
        return json.loads(cpath.read_text())

    state = {
        "name": name,
        "port": port,
        "started": _now(),
        "version": "0.3.0-prototype",
        "committee_path": str(cpath),
        "committee_id": None,
        "committee_version": None,
        "threshold": None,
        "n": None,
        "routing": {},  # str(party_id) -> {url, server_name}  (api_key not exported)
        "stats": {"requests": 0, "errors": 0, "members_called": 0},
    }
    # _api_keys lives outside `state` and is never returned to clients.
    _api_keys: dict[int, str] = {}

    lock = threading.Lock()

    def apply_committee(c: dict) -> dict:
        """Refresh in-memory routing table from a committee doc. Returns diff."""
        prev = set(_api_keys.keys())
        new: dict[int, str] = {}
        routing = {}
        for m in c["members"]:
            pid = int(m["party_id"])
            api = m.get("api_key", "")
            if not api:
                raise RuntimeError(
                    f"member {m['name']} missing api_key -- aggregator cannot route"
                )
            new[pid] = api
            routing[str(pid)] = {"url": m["url"], "server_name": m.get("server_name") or m["name"]}
        _api_keys.clear(); _api_keys.update(new)
        state["committee_id"]      = c["id"]
        state["committee_version"] = c["version"]
        state["threshold"]         = c["threshold"]
        state["n"]                 = c["n"]
        state["routing"]           = routing
        return {
            "added":   sorted(set(new.keys()) - prev),
            "removed": sorted(prev - set(new.keys())),
            "version": c["version"],
        }

    apply_committee(load_committee())

    def persist_log(kind: str, payload: dict) -> None:
        with open(sd / "events.jsonl", "a") as f:
            f.write(json.dumps({"ts": _now(), "kind": kind, **payload}, default=str) + "\n")

    def fan_out_fetch(req_id: str, package_id: str, identity: str,
                      tx_bytes: str) -> dict:
        """Toy partial-key fetch: call t members, combine via xor of share commitments."""
        threshold = state["threshold"]
        partial_results: list[dict] = []
        errors: list[dict] = []
        ordered_parties = sorted(_api_keys.keys())
        for pid in ordered_parties:
            url = state["routing"][str(pid)]["url"] + "/seal/fetch_partial"
            api = _api_keys[pid]
            resp, e = _http(url, method="POST", body={
                "req_id": req_id, "package_id": package_id,
                "id": identity, "tx_bytes": tx_bytes,
                "committee_id": state["committee_id"],
                "version": state["committee_version"],
            }, headers={"Authorization": f"Bearer {api}"}, timeout=4)
            if e:
                errors.append({"party_id": pid, **e})
                continue
            partial_results.append({"party_id": pid, **resp})
            state["stats"]["members_called"] += 1
            if len(partial_results) >= threshold:
                break
        if len(partial_results) < threshold:
            return {"ok": False, "error": "below threshold",
                    "got": len(partial_results), "needed": threshold, "errors": errors}
        # toy combine: xor of the per-member commitments
        combined = bytearray(32)
        for pr in partial_results:
            commit_hex = pr.get("commitment", "")
            try:
                cb = bytes.fromhex(commit_hex)
            except ValueError:
                continue
            for i in range(min(32, len(cb))):
                combined[i] ^= cb[i]
        return {
            "ok": True,
            "committee_id": state["committee_id"],
            "committee_version": state["committee_version"],
            "threshold": threshold,
            "parties_used": [pr["party_id"] for pr in partial_results],
            "combined_key_hex": combined.hex(),
            "errors_during_fanout": errors,
        }

    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt, *a): pass

        def _send(self, code: int, body: dict) -> None:
            data = json.dumps(body, default=str).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _read_body(self) -> dict:
            n = int(self.headers.get("Content-Length", "0"))
            return json.loads(self.rfile.read(n)) if n else {}

        def _check_admin(self) -> bool:
            auth = self.headers.get("Authorization", "")
            if not auth.startswith("Bearer "):
                self._send(401, {"error": "missing bearer token"}); return False
            if auth[7:] != coord_key:
                self._send(403, {"error": "bad coord_key"}); return False
            return True

        def do_GET(self):
            with lock:
                if self.path == "/health":
                    self._send(200, {"status": "ok", "name": name, "ts": _now()}); return
                if self.path == "/info":
                    self._send(200, state); return
                if self.path == "/committee":
                    safe = json.loads(cpath.read_text())
                    for m in safe.get("members", []):
                        m.pop("api_key", None); m.pop("coord_key", None)
                    self._send(200, safe); return
                self._send(404, {"error": "not found"})

        def do_POST(self):
            with lock:
                try:
                    p = self.path
                    if p == "/v1/fetch_key":
                        body = self._read_body()
                        state["stats"]["requests"] += 1
                        result = fan_out_fetch(
                            req_id=body.get("req_id", "req-" + _now()),
                            package_id=body.get("package_id", ""),
                            identity=body.get("id", ""),
                            tx_bytes=body.get("tx_bytes", ""),
                        )
                        persist_log("fetch_key", {"ok": result.get("ok"),
                                                  "parties_used": result.get("parties_used", []),
                                                  "id": body.get("id")})
                        if not result.get("ok"):
                            state["stats"]["errors"] += 1
                            self._send(503, result); return
                        self._send(200, result); return
                    if p == "/admin/reload":
                        if not self._check_admin(): return
                        try:
                            diff = apply_committee(load_committee())
                        except Exception as e:
                            self._send(500, {"error": str(e)}); return
                        persist_log("reload", diff)
                        self._send(200, {"ok": True, "diff": diff,
                                         "version": state["committee_version"]})
                        return
                    self._send(404, {"error": "not found"})
                except Exception as e:
                    self._send(500, {"error": str(e), "trace": traceback.format_exc()})

    socketserver.ThreadingTCPServer.allow_reuse_address = True
    srv = socketserver.ThreadingTCPServer((bind, port), H)
    print(f"[aggregator {name}] listening http://{bind}:{port}  "
          f"committee={state['committee_id']} V{state['committee_version']} "
          f"t={state['threshold']}/n={state['n']}")
    sys.stdout.flush()
    persist_log("started", {"port": port, "committee_id": state["committee_id"]})
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        srv.shutdown()


def _main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--name", required=True)
    ap.add_argument("--committee-path", required=True)
    ap.add_argument("--state-dir", required=True)
    ap.add_argument("--coord-key", required=True)
    ap.add_argument("--bind", default="127.0.0.1",
                    help="bind address (0.0.0.0 to accept remote connections)")
    a = ap.parse_args()
    run_aggregator(port=a.port, name=a.name, committee_path=a.committee_path,
                   state_dir=a.state_dir, coord_key=a.coord_key, bind=a.bind)


if __name__ == "__main__":
    _main()
