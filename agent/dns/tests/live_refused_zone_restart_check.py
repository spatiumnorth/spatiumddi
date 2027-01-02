#!/usr/bin/env python3
"""Live check: a zone named refuses keeps its newest records over a start (#6147).

Runs INSIDE the built bind9 agent image, as ``spatium``. It starts the real
entrypoint (agent and ``named``) against a small control plane of its own, and
restarts it as a deleted pod does (SIGTERM) and as a crash does (SIGKILL).

What it proves. A zone whose new file named refuses is kept on its last good
copy (#1403). Its newest records are in the journal beside the file until named
writes the file, up to 15 minutes later, and the hold took the file alone:

* after a start the zone answers what it answered before, under a serial no
  lower, also after an apply that ran while it was held;
* so it does with the control plane away, from the cached config;
* so it does when the agent is killed part way through a start;
* a record change after the start leaves the other records alone;
* once the refused record is mended the zone takes the control plane's file;
* all of it for a signed zone too, which stays signed;
* and in a group with views, where a start must not lose the last good copy.

Exits non-zero on the first failed expectation. Never skips.
"""

from __future__ import annotations

import copy
import json
import os
import shutil
import signal
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import dns.message
import dns.query
import dns.rdatatype

_STATE = Path("/var/lib/spatium-dns-agent")
_PORT = 8099
_SECRET = "c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0MDE="
_FAILURES: list[str] = []


def _dump(path: Path) -> None:
    """The agent's log, cut to what explains a failure."""
    wanted = (
        "held",
        "bootstrap",
        "apply_guard",
        "error",
        "warning",
        "serial",
        "reload",
        "named_started",
        "loaded",
    )
    lines = path.read_text(errors="replace").splitlines()
    for line in [x for x in lines if any(w in x for w in wanted)][-120:]:
        print("    " + line[:400])


def check(label: str, ok: bool, detail: str = "") -> None:
    print(f"  {'PASS' if ok else 'FAIL'}  {label}{f'  — {detail}' if detail else ''}")
    if not ok:
        _FAILURES.append(label)


class ControlPlane:
    """Serves one bundle. ``away``: every request fails."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.zones: dict[str, dict[str, Any]] = {}
        self.views = False
        self.structure = 0
        self.version = 0
        self.ops: list[dict[str, Any]] = []
        self.acks: dict[str, str] = {}
        self.away = False
        # Raised when an agent is killed: a long-poll it left behind must not
        # take a record op meant for the next one.
        self.generation = 0

    def bundle(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "etag": f"e{self.version}",
            "structural_etag": f"s{self.structure}",
            "options": {
                "forwarders": [],
                "recursion_enabled": False,
                "allow_query": ["any"],
                "dnssec_validation": "no",
            },
            "tsig_keys": [
                {
                    "name": "spatium-group",
                    "secret": _SECRET,
                    "algorithm": "hmac-sha256",
                    "loopback": True,
                }
            ],
            "zones": copy.deepcopy(list(self.zones.values())),
            "pending_record_ops": list(self.ops),
        }
        if self.views:
            out["views"] = [{"name": "v1", "match_clients": ["any"], "recursion": False}]
        return out

    # ── what an operator does ────────────────────────────────────────────

    def add_zone(self, name: str, *, signed: bool = False) -> None:
        with self.lock:
            zone: dict[str, Any] = {
                "name": name,
                "type": "primary",
                "ttl": 300,
                "serial": 1,
                "dnssec_enabled": signed,
                "update_acl": [],
                "allow_transfer": None,
                "records": [
                    {"name": "www", "type": "A", "value": "192.0.2.10", "ttl": 300},
                    {"name": "mail", "type": "A", "value": "192.0.2.11", "ttl": 300},
                ],
            }
            if self.views:
                zone["view_name"] = "v1"
            self.zones[name] = zone
            self.structure += 1
            self.version += 1

    def change(self, zone: str, op: str, name: str, rtype: str, value: str) -> str:
        """A record write: into the bundle's records, and as a record op in a
        group without views (with views it is a structural change)."""
        with self.lock:
            z = self.zones[zone]
            records = [r for r in z["records"] if (r["name"], r["type"]) != (name, rtype)]
            record = {"name": name, "type": rtype, "value": value, "ttl": 300}
            if op != "delete":
                records.append(record)
            z["records"] = records
            z["serial"] += 1
            self.version += 1
            op_id = f"op{self.version}"
            if self.views:
                self.structure += 1
            else:
                self.ops.append(
                    {
                        "op_id": op_id,
                        "op": op,
                        "zone_name": zone,
                        "record": record,
                        "target_serial": z["serial"],
                    }
                )
            return op_id


CP = ControlPlane()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args: Any) -> None:
        pass

    def _reply(self, status: int, body: Any = None, etag: str | None = None) -> None:
        data = b"" if body is None else json.dumps(body).encode()
        self.send_response(status)
        if etag:
            self.send_header("ETag", etag)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:
        if CP.away:
            return self._reply(503)
        if not self.path.startswith("/api/v1/dns/agents/config"):
            return self._reply(200, {})
        generation = CP.generation
        deadline = time.time() + 1
        while True:
            with CP.lock:
                if generation != CP.generation:
                    return self._reply(304)
                if self.headers.get("If-None-Match") != f"e{CP.version}" or CP.ops:
                    bundle = CP.bundle()
                    CP.ops = []
                    return self._reply(200, bundle, bundle["etag"])
            if time.time() > deadline:
                return self._reply(304)
            time.sleep(0.1)

    def do_POST(self) -> None:
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if CP.away:
            return self._reply(503)
        if self.path.endswith("/register"):
            return self._reply(200, {"agent_token": "t", "server_id": "s"})
        if self.path.endswith("/heartbeat"):
            try:
                for ack in json.loads(raw).get("ops_ack") or []:
                    CP.acks[ack["op_id"]] = ack.get("result", "")
            except (ValueError, KeyError, AttributeError):
                pass  # not a body this check reads
        return self._reply(200, {})


class Server(ThreadingHTTPServer):
    def handle_error(self, request: Any, client_address: Any) -> None:
        pass  # an agent killed mid-request drops its connection


# ── the agent ────────────────────────────────────────────────────────────


class Agent:
    def __init__(self) -> None:
        self.proc: subprocess.Popen[bytes] | None = None
        self.log = Path("/tmp/agent.log")

    def start(self) -> None:
        env = dict(
            os.environ,
            CONTROL_PLANE_URL=f"http://127.0.0.1:{_PORT}",
            DNS_AGENT_KEY="k" * 64,
            SERVER_NAME="ns1",
        )
        with self.log.open("ab") as out:
            self.proc = subprocess.Popen(
                ["/usr/local/bin/spatium-dns-entrypoint"],
                env=env,
                stdout=out,
                stderr=subprocess.STDOUT,
                start_new_session=True,
            )

    def stop(self) -> None:
        """A deleted pod: SIGTERM reaches the agent alone (tini), which exits,
        and the container then takes named with it."""
        if self.proc is not None:
            self.proc.send_signal(signal.SIGTERM)
            try:
                self.proc.wait(timeout=40)
            except subprocess.TimeoutExpired:
                pass  # ``kill`` below ends it
        self.kill()

    def kill(self) -> None:
        """A crash: agent and named at once."""
        if self.proc is None:
            return
        try:
            os.killpg(self.proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass  # already gone
        self.proc.wait()
        self.proc = None
        with CP.lock:
            CP.generation += 1
        deadline = time.time() + 10
        while time.time() < deadline and _ask("health.invalid.", "TXT") is not None:
            time.sleep(0.2)

    def events(self, needle: str) -> int:
        return self.log.read_text(errors="replace").count(needle)


def _ask(name: str, rtype: str):
    query = dns.message.make_query(name, rtype, want_dnssec=True)
    try:
        return dns.query.tcp(query, "127.0.0.1", timeout=2)
    except Exception:  # noqa: BLE001 — not answering
        return None


def _a(name: str) -> str:
    r = _ask(name, "A")
    if r is None:
        return "no answer"
    found = [x.to_text() for rr in r.answer if rr.rdtype == dns.rdatatype.A for x in rr]
    return ",".join(found) or dns.rcode.to_text(r.rcode())


def _serial(zone: str) -> int | None:
    r = _ask(zone, "SOA")
    if r is None:
        return None
    for rr in r.answer:
        if rr.rdtype == dns.rdatatype.SOA:
            return rr[0].serial
    return None


def _signed(name: str) -> bool:
    r = _ask(name, "A")
    return r is not None and any(x.rdtype == dns.rdatatype.RRSIG for x in r.answer)


def _wait(ready, timeout: float = 40) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if ready():
            return True
        time.sleep(0.2)
    return False


def _answers(zone: str, names: tuple[str, ...] = ("www", "mail", "late")) -> str:
    return " ".join(f"{n}={_a(f'{n}.{zone}')}" for n in names)


def _expect(label: str, zone: str, want: str, floor: int | None, signed: bool) -> None:
    names = tuple(part.split("=")[0] for part in want.split())
    _wait(lambda: _answers(zone, names) == want)
    check(f"{label}: answers", _answers(zone, names) == want, _answers(zone, names))
    if floor is not None:
        _wait(lambda: (_serial(zone) or 0) >= floor, 10)
        got = _serial(zone)
        check(
            f"{label}: serial not back",
            got is not None and got >= floor,
            f"{floor} -> {got}",
        )
    if signed:
        _wait(lambda: _signed(f"www.{zone}"), 20)
        check(f"{label}: signed", _signed(f"www.{zone}"))


def _restart(agent: Agent, crash: bool = False) -> None:
    if crash:
        agent.kill()
    else:
        agent.stop()
    agent.start()
    _wait(lambda: _ask("health.invalid.", "TXT") is not None)


_GOOD = "www=192.0.2.99 mail=192.0.2.11 late=192.0.2.13"


def _refused_with_changes(agent: Agent, zone: str, signed: bool) -> int:
    """A zone holding a record BIND refuses, and changes made after it. Returns
    the serial served at the end."""
    CP.add_zone(zone, signed=signed)
    agent.start()
    _wait(lambda: _a(f"www.{zone}") == "192.0.2.10")
    if signed:
        _wait(lambda: _signed(f"www.{zone}"))
        check("signed to begin with", _signed(f"www.{zone}"))
    bad = CP.change(zone, "create", "@", "NS", f"ns9.{zone}")
    _wait(lambda: bad in CP.acks)
    check("BIND refused the NS record", CP.acks.get(bad) == "error", str(CP.acks))
    CP.change(zone, "update", "www", "A", "192.0.2.99")
    CP.change(zone, "create", "late", "A", "192.0.2.13")
    _expect("changes applied", zone, _GOOD, None, signed)
    time.sleep(2)
    return _serial(zone) or 0


def cut_short(
    agent: Agent, zone: str, want: str, floor: int, signed: bool, rounds: int = 2
) -> None:
    """Starts killed part way through, at times that fall in the render, the
    check, the swap and named's load."""
    names = tuple(part.split("=")[0] for part in want.split())
    for n in range(rounds):
        for delay in (0.3, 0.6, 0.9, 1.2, 1.6, 2.2, 3.0):
            agent.kill()
            agent.start()
            time.sleep(delay + n * 0.05)
        _restart(agent)
        _expect(f"after starts cut short, round {n + 1}", zone, want, floor, signed)
        if _answers(zone, names) != want:
            return


def without_views(agent: Agent, signed: bool) -> None:
    zone = f"{'signed' if signed else 'plain'}.example."
    print(f"\n=== {'signed' if signed else 'unsigned'}, no views ===")
    floor = _refused_with_changes(agent, zone, signed)

    _restart(agent)
    _expect("start", zone, _GOOD, floor, signed)
    check("the zone is held back", agent.events("bind9_zones_held_back") > 0)

    CP.change(zone, "update", "mail", "A", "192.0.2.77")
    held = "www=192.0.2.99 mail=192.0.2.77 late=192.0.2.13"
    _expect("a change after it", zone, held, floor, signed)
    floor = _serial(zone) or floor

    applied = agent.events("structural_reload_applied")
    CP.add_zone(f"other-{zone}")
    _wait(lambda: agent.events("structural_reload_applied") > applied)
    CP.change(zone, "create", "more", "A", "192.0.2.14")
    held += " more=192.0.2.14"
    _expect("a change after an apply", zone, held, floor, signed)
    time.sleep(2)
    floor = _serial(zone) or floor
    _restart(agent)
    _expect("start after that apply", zone, held, floor, signed)
    _restart(agent, crash=True)
    _expect("start after a crash", zone, held, floor, signed)

    CP.away = True
    _restart(agent)
    _expect("start, control plane away", zone, held, floor, signed)
    CP.away = False

    cut_short(agent, zone, held, floor, signed)

    CP.change(zone, "create", "ns9", "A", "192.0.2.53")
    held += " ns9=192.0.2.53"
    _expect("mended", zone, held, floor, signed)
    floor = _serial(zone) or floor
    _restart(agent)
    _expect("start, mended", zone, held, floor, signed)
    floor = _serial(zone) or floor
    holds = agent.events("bind9_zones_held_back")
    CP.change(zone, "delete", "@", "NS", f"ns9.{zone}")
    CP.change(zone, "update", "www", "A", "192.0.2.100")
    CP.add_zone(f"third-{zone}")
    held = held.replace("www=192.0.2.99", "www=192.0.2.100")
    _expect("valid again, applied", zone, held, floor, signed)
    check("nothing held any more", agent.events("bind9_zones_held_back") == holds)


def with_views(agent: Agent, signed: bool) -> None:
    zone = f"{'vsigned' if signed else 'vplain'}.example."
    print(f"\n=== {'signed' if signed else 'unsigned'}, one view ===")
    CP.views = True
    CP.add_zone(zone, signed=signed)
    agent.start()
    CP.change(zone, "update", "www", "A", "192.0.2.99")
    good = "www=192.0.2.99 mail=192.0.2.11"
    _expect("before", zone, good, None, signed)
    CP.change(zone, "create", "@", "NS", f"ns9.{zone}")
    _wait(lambda: agent.events("bind9_zones_held_back") > 0)
    time.sleep(2)
    floor = _serial(zone) or 0
    for label, crash in (("start", False), ("start after a crash", True)):
        _restart(agent, crash)
        _expect(label, zone, good, floor, signed)
    CP.away = True
    _restart(agent)
    _expect("start, control plane away", zone, good, floor, signed)
    CP.away = False
    CP.change(zone, "create", "ns9", "A", "192.0.2.53")
    _expect("mended", zone, good + " ns9=192.0.2.53", floor, signed)


def main() -> int:
    global CP
    server = Server(("127.0.0.1", _PORT), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    only = sys.argv[1:]
    for name, step, signed in (
        ("plain", without_views, False),
        ("signed", without_views, True),
        ("views", with_views, False),
        ("views-signed", with_views, True),
    ):
        if only and name not in only:
            continue
        for path in _STATE.iterdir():
            if path.is_dir():
                shutil.rmtree(path)
            else:
                path.unlink()
        CP = ControlPlane()
        agent = Agent()
        agent.log = Path(f"/tmp/agent-{name}.log")
        failed = len(_FAILURES)
        try:
            step(agent, signed)
        finally:
            agent.kill()
            if len(_FAILURES) > failed:
                _dump(agent.log)
    print(f"\n{'FAILED: ' + ', '.join(_FAILURES) if _FAILURES else 'all passed'}")
    return 1 if _FAILURES else 0


if __name__ == "__main__":
    sys.exit(main())
