#!/usr/bin/env python3
"""Live check: a signed zone comes through an agent restart (#6139, #6138).

Runs INSIDE the built bind9 agent image, as ``spatium``, like
``live_dynamic_restart_check.py``: it drives the real :class:`Bind9Driver`
through ``apply_config`` against a real ``named``.

What it proves. named keeps an inline-signed zone's signed copy and journal
beside the zone's file, and every apply swaps the whole rendered directory.
A start then found no signed copy, and signed the zone afresh: under an
earlier serial than it had served, without signatures until it was done.

* after re-signing and two applies that leave the zone alone, a restart serves
  it signed at the same serial, from the same signed copy;
* so does a restart after SIGKILL;
* records changed while the agent was down are served, signed, later;
* a cut-off journal is left behind and the zone is signed again, not failed,
  also one short of a single byte, which named itself loads and half applies;
* where the private half of the zone's key is gone the copy is left behind, so
  a change made meanwhile is still served;
* in a group with views, a record change after a restart reloads that zone
  alone (#6140);
* moved to one view, to two, to another and back, unsigned and signed again,
  while running and while down, after outside updates and while the zone is
  refused, the served serial goes on and a plain secondary follows it (#6215);
* so it does for a view that goes from one ``in-view`` copy to another.

Exits non-zero on the first failed expectation. Never skips.
"""

from __future__ import annotations

import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

_ZONE = "signed.example."
_SECRET = "c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0MDE="
_FAILURES: list[str] = []


def check(label: str, ok: bool, detail: str = "") -> None:
    print(f"  {'PASS' if ok else 'FAIL'}  {label}{f'  — {detail}' if detail else ''}")
    if not ok:
        _FAILURES.append(label)


def _bundle(
    www: str = "192.0.2.1", other: int = 0, serial: int = 5, view: str | None = None
) -> dict:
    def zone(name: str, address: str, signed: bool, serial: int) -> dict:
        out = {
            "name": name,
            "type": "primary",
            "ttl": 3600,
            "serial": serial,
            "dnssec_enabled": signed,
            "update_acl": [],
            "allow_transfer": None,
            "records": [{"name": "www", "type": "A", "value": address, "ttl": 300}],
        }
        if view:
            out["view_name"] = view
        return out

    bundle = {
        "options": {
            "forwarders": [],
            "recursion_enabled": False,
            "allow_query": ["any"],
            "dnssec_validation": "no",
        },
        "tsig_keys": [
            {"name": "spatium-group", "secret": _SECRET, "algorithm": "hmac-sha256"}
        ],
        "zones": [zone(_ZONE, www, True, serial)]
        + [zone(f"other{i}.example.", "192.0.2.100", False, 1) for i in range(other)],
    }
    if view:
        bundle["views"] = [{"name": view, "match_clients": ["any"], "recursion": False}]
    return bundle


def _rndc_keys(state: Path) -> None:
    """What the image entrypoint does on first boot, into this state dir."""
    subprocess.run(
        ["rndc-confgen", "-a", "-k", "spatium-rndc", "-A", "hmac-sha256"]
        + ["-c", str(state / "rndc.key")],
        check=True,
        capture_output=True,
    )
    (state / "rndc.conf").write_text(
        'options {\n    default-server 127.0.0.1;\n    default-key    "spatium-rndc";\n};\n'
        f'include "{state / "rndc.key"}";\n'
    )


def _ask(name: str, rtype: str, port: int = 53):
    import dns.message
    import dns.query

    query = dns.message.make_query(name, rtype, want_dnssec=True)
    try:
        return dns.query.tcp(query, "127.0.0.1", timeout=3, port=port)
    except Exception:  # noqa: BLE001 — not answering yet
        return None


def _serial() -> int | None:
    r = _ask(_ZONE, "SOA")
    return r.answer[0][0].serial if r is not None and r.answer else None


def _signed() -> bool:
    import dns.rdatatype

    r = _ask(f"www.{_ZONE}", "A")
    return r is not None and any(x.rdtype == dns.rdatatype.RRSIG for x in r.answer)


def _apex_signed() -> bool:
    import dns.rdatatype

    r = _ask(_ZONE, "DNSKEY")
    return r is not None and any(x.rdtype == dns.rdatatype.RRSIG for x in r.answer)


def _key_dir() -> str:
    from spatium_dns_agent.drivers import bind9

    return bind9.DNSSEC_KEY_DIR


def _www() -> str:
    r = _ask(f"www.{_ZONE}", "A")
    if r is None:
        return "no answer"
    return ",".join(x.to_text() for rr in r.answer if rr.rdtype == 1 for x in rr)


def _wait(ready, timeout: float = 30) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline and not ready():
        time.sleep(0.2)


def _rndc(state: Path, *args: str) -> None:
    subprocess.run(
        ["rndc", "-c", str(state / "rndc.conf"), *args],
        check=True,
        capture_output=True,
    )


def _resign(state: Path, *scope: str) -> None:
    """Stands in for named's own re-signing: only the signed serial moves."""
    for _ in range(3):
        _rndc(state, "sign", _ZONE, *scope)
        time.sleep(1)


def _stop(driver, sig: int = signal.SIGTERM) -> None:
    pid = driver.daemon_pid
    if not pid:
        return
    try:
        os.kill(pid, sig)
    except OSError:
        return
    deadline = time.time() + 15
    while time.time() < deadline and driver.daemon_running():
        time.sleep(0.2)
    try:
        os.waitpid(pid, 0)
    except ChildProcessError:
        pass


def _start(state: Path, bundle: dict):
    from spatium_dns_agent.drivers.bind9 import Bind9Driver

    driver = Bind9Driver(state_dir=state)
    driver.apply_config(bundle)
    _wait(lambda: _serial() is not None)
    return driver


def _inode(path: Path) -> int | None:
    return path.stat().st_ino if path.exists() else None


def restarts(state: Path) -> None:
    print("\n=== re-signed, two other applies, restart ===")
    driver = _start(state, _bundle())
    _wait(_signed)
    check("signed to begin with", _signed())
    _resign(state)
    for n in (1, 2):
        driver.apply_config(_bundle(other=n))
    copy = state / "rendered" / "zones" / f"{_ZONE}db.signed"
    for sig in (signal.SIGTERM, signal.SIGKILL):
        name = signal.Signals(sig).name
        served, inode = _serial(), _inode(copy)
        _stop(driver, sig)
        driver = _start(state, _bundle(other=2))
        check(f"{name}: signed at the first answer", _signed())
        check(
            f"{name}: the same serial", _serial() == served, f"{served} -> {_serial()}"
        )
        check(
            f"{name}: the same signed copy", inode is not None and _inode(copy) == inode
        )
        _resign(state)

    print("\n=== records changed while down ===")
    served = _serial()
    _stop(driver)
    driver = _start(state, _bundle("192.0.2.2", other=2, serial=6))
    _wait(lambda: _www() == "192.0.2.2")
    check("the change is served, signed", _www() == "192.0.2.2" and _signed(), _www())
    check("under a later serial", _serial() > served, f"{served} -> {_serial()}")

    print("\n=== a cut-off journal ===")
    _resign(state)
    served = _serial()
    _stop(driver)
    journal = copy.with_name(copy.name + ".jnl")
    check("there is a journal to cut", journal.exists())
    if journal.exists():
        journal.write_bytes(journal.read_bytes()[:200])
    driver = _start(state, _bundle("192.0.2.2", other=2, serial=6))
    _wait(_signed)
    check("the zone is served, signed", _signed(), _www())
    _wait(lambda: (_serial() or 0) >= served, 10)
    check("the serial is not back", _serial() >= served, f"{served} -> {_serial()}")

    print("\n=== a journal one byte short ===")
    _wait(_signed)
    _resign(state)
    served = _serial()
    _stop(driver)
    journal.write_bytes(journal.read_bytes()[:-1])
    driver = _start(state, _bundle("192.0.2.2", other=2, serial=6))
    _wait(lambda: _apex_signed() and (_serial() or 0) >= served, 20)
    check("the DNSKEY set is signed", _apex_signed())
    check("the serial is not back", _serial() >= served, f"{served} -> {_serial()}")

    print("\n=== the private key is gone ===")
    _resign(state)
    _stop(driver)
    for key in Path(_key_dir()).glob("K*.private"):
        key.unlink()
    driver = _start(state, _bundle("192.0.2.3", other=2, serial=7))
    _wait(lambda: _www() == "192.0.2.3")
    check("the change is served", _www() == "192.0.2.3", _www())
    _stop(driver)


def views(state: Path) -> None:
    print("\n=== views: a change after a restart reloads one zone (#6140) ===")

    def bundle(address: str, serial: int) -> dict:
        b = _bundle(view="v1", other=1, serial=5)
        other = b["zones"][1]
        other["serial"] = serial
        other["records"][0]["value"] = address
        return b

    driver = _start(state, bundle("192.0.2.100", 1))
    _wait(_signed)
    _resign(state, "IN", "v1")
    _stop(driver)
    driver = _start(state, bundle("192.0.2.100", 1))
    reloaded: list[int] = []
    reload = driver._reload_rendered_zones

    def counted(base, only=None, already_frozen=()):
        reloaded.append(len(only or ()))
        return reload(base, only, already_frozen)

    driver._reload_rendered_zones = counted
    for n in (1, 2):
        driver.apply_config(bundle(f"192.0.2.{100 + n}", 1 + n))
    check("one zone each time", reloaded == [1, 1], str(reloaded))
    _stop(driver)


_SECONDARY_PORT = 5391


class _Secondary:
    """A plain named that takes the zone from the agent's by zone transfer."""

    def __init__(self, root: Path) -> None:
        self.conf = root / "named.conf"
        self.rndc = root / "rndc.conf"
        self.log = (root / "named.log").open("w")
        key = 'key "sec" { algorithm hmac-sha256; secret "' + _SECRET + '"; };\n'
        self.rndc.write_text(
            key + "options { default-server 127.0.0.1; default-port 9953; "
            'default-key "sec"; };\n'
        )
        self.conf.write_text(
            key + "controls { inet 127.0.0.1 port 9953 allow { 127.0.0.1; } "
            'keys { "sec"; }; };\n'
            f'options {{ directory "{root}"; pid-file none; session-keyfile none; '
            f"listen-on port {_SECONDARY_PORT} {{ 127.0.0.1; }}; "
            "listen-on-v6 { none; }; recursion no; dnssec-validation no; };\n"
            f'zone "{_ZONE}" {{ type secondary; primaries {{ 127.0.0.1; }}; '
            'file "sec.db"; };\n'
        )
        # Under another name, so the agent does not take it for its own named.
        (root / "secondary").symlink_to(shutil.which("named"))
        self.proc = subprocess.Popen(
            [str(root / "secondary"), "-g", "-c", str(self.conf)],
            stdout=self.log,
            stderr=self.log,
        )

    def follow(self, want: int | None) -> int | None:
        """Ask the primary again, as a NOTIFY would, and return the serial held."""
        deadline = time.time() + 30
        held = None
        while time.time() < deadline:
            subprocess.run(
                ["rndc", "-c", str(self.rndc), "refresh", _ZONE],
                capture_output=True,
                check=False,
            )
            time.sleep(1)
            r = _ask(_ZONE, "SOA", _SECONDARY_PORT)
            held = r.answer[0][0].serial if r is not None and r.answer else None
            if held is not None and want is not None and held >= want:
                break
        return held

    def stop(self) -> None:
        self.proc.kill()
        self.proc.wait()
        self.log.close()


def _view_serial(state: Path, view: str) -> int | None:
    out = subprocess.run(
        ["rndc", "-c", str(state / "rndc.conf"), "zonestatus", _ZONE, "IN", view],
        capture_output=True,
        text=True,
        check=False,
    ).stdout
    for line in out.splitlines():
        key, _, value = line.partition(":")
        if key == "signed serial":
            return int(value)
    return None


def _outside_update(n: int) -> None:
    """A third party's RFC 2136 update, signed with a key the zone allows."""
    import dns.query
    import dns.tsigkeyring
    import dns.update

    update = dns.update.Update(
        _ZONE,
        keyring=dns.tsigkeyring.from_text({"spatium-group.": _SECRET}),
        keyalgorithm="hmac-sha256",
    )
    update.add(f"outside{n}", 300, "A", "192.0.2.50")
    dns.query.tcp(update, "127.0.0.1", timeout=3)


def moves(state: Path) -> None:
    """#6215: what a signed zone is served at never goes back."""

    def bundle(
        views: tuple[str, ...] = (), signed: bool = True, serial: int = 5
    ) -> dict:
        out = _bundle(serial=serial)
        zone = out["zones"][0]
        zone["dnssec_enabled"] = signed
        zone["allow_transfer"] = ["127.0.0.1"]
        if views:
            # A record of its own keeps each view's copy a file of its own:
            # views that render alike share one through ``in-view``.
            out["zones"] = [
                {
                    **zone,
                    "view_name": v,
                    "records": zone["records"]
                    + [{"name": v, "type": "A", "value": "192.0.2.7", "ttl": 300}],
                }
                for v in views
            ]
            out["views"] = [
                {"name": v, "match_clients": ["any"], "recursion": False} for v in views
            ]
        return out

    def refused(views: tuple[str, ...] = (), signed: bool = True) -> dict:
        """The zone with a record named will not load: held on its last copy."""
        out = bundle(views, signed)
        for zone in out["zones"]:
            zone["records"] = zone["records"] + [
                {"name": "@", "type": "NS", "value": f"ns9.{_ZONE}", "ttl": 300}
            ]
        return out

    secondary_dir = state / "secondary"
    secondary_dir.mkdir()
    driver = _start(state, bundle())
    _wait(_signed)
    _resign(state)
    secondary = _Secondary(secondary_dir)
    last = 0

    def step(label: str, signed: bool, view_kept: bool = False) -> None:
        nonlocal last
        # A view that keeps its file keeps its serial too.
        on = (lambda n: n >= last) if view_kept else (lambda n: n > last)
        _wait(lambda: on(_serial() or 0) and _signed() == signed, 30)
        now = _serial() or 0
        check(f"{label}: the serial did not go back", on(now), f"{last} -> {now}")
        check(f"{label}: {'signed' if signed else 'unsigned'}", _signed() == signed)
        held = secondary.follow(now)
        check(f"{label}: the secondary has it", (held or 0) >= now, f"{held}")
        last = max(now, held or 0)

    try:
        print("\n=== moved and unsigned on a running server (#6215) ===")
        step("signed", True)
        for label, views, signed, scope in (
            ("to one view", ("v1",), True, ("IN", "v1")),
            ("to two views", ("v1", "v2"), True, ("IN", "v2")),
            ("to the other view alone", ("v2",), True, ("IN", "v2")),
            ("back to no view", (), True, ()),
            ("DNSSEC off", (), False, ()),
            ("DNSSEC on again", (), True, ()),
        ):
            before = last
            driver.apply_config(bundle(views, signed))
            step(label, signed, view_kept=label == "to two views")
            if label == "to two views":
                _wait(lambda floor=before: (_view_serial(state, "v2") or 0) > floor)
                added = _view_serial(state, "v2") or 0
                check(
                    "the added view is past it", added > before, f"{before} -> {added}"
                )
            if signed:
                _resign(state, *scope)
                last = max(last, _serial() or 0)
                secondary.follow(last)

        print("\n=== updates from outside, then unsigned and moved (#6215) ===")
        for n in range(5):
            _outside_update(n)
        _wait(lambda: (_serial() or 0) >= last + 5)
        last = max(last, _serial() or 0)
        secondary.follow(last)
        driver.apply_config(bundle(signed=False))
        step("DNSSEC off after outside updates", False)
        for n in range(5, 10):
            _outside_update(n)
        last = _serial() or 0
        secondary.follow(last)
        driver.apply_config(bundle(("v1",), False))
        step("moved after outside updates", False)

        print("\n=== a refused zone (#6147, #6215) ===")
        driver.apply_config(bundle())
        step("signed and back to no view", True)
        _resign(state)
        last = max(last, _serial() or 0)
        secondary.follow(last)
        # A change still only in the journal when the zone is refused.
        _outside_update(20)
        _wait(lambda: (_serial() or 0) > last)
        driver.apply_config(refused(signed=False))
        step("DNSSEC off while refused", False)
        r = _ask(f"outside20.{_ZONE}", "A")
        check("the journal's record is still served", bool(r is not None and r.answer))
        driver.apply_config(bundle())
        step("mended and signed", True)
        _resign(state)
        last = max(last, _serial() or 0)
        secondary.follow(last)
        driver.apply_config(refused(("v1",)))
        check("moved while refused: not served", _serial() is None, f"{_serial()}")
        driver.apply_config(bundle(("v1",)))
        step("mended after the move", True)

        _resign(state, "IN", "v1")
        last = max(last, _serial() or 0)
        secondary.follow(last)
        driver.apply_config(bundle())
        step("no view before the stop", True)

        print("\n=== both while down (#6215) ===")
        _stop(driver)
        driver = _start(state, bundle(("v1",), False))
        step("a view and DNSSEC off at a start", False)
        driver.apply_config(bundle((), False, serial=6))
        now = _serial() or 0
        check("no view again: not back", now > last, f"{last} -> {now}")
        _stop(driver)
    finally:
        secondary.stop()


def shared_views(state: Path) -> None:
    """#6215: views that render alike share one copy. A view moved from one
    shared copy to another moves no file."""

    def bundle(**addresses: str) -> dict:
        out = _bundle()
        # The control plane's own key: with another one, views never share.
        out["tsig_keys"][0]["loopback"] = True
        zone = out["zones"][0]
        out["zones"] = [
            {
                **zone,
                "view_name": v,
                "records": [{"name": "www", "type": "A", "value": a, "ttl": 300}],
            }
            for v, a in addresses.items()
        ]
        out["views"] = [
            {"name": v, "match_clients": ["any"], "recursion": False} for v in addresses
        ]
        return out

    print("\n=== a view takes up another shared copy (#6215) ===")
    one, other = "192.0.2.1", "192.0.2.2"
    driver = _start(state, bundle(v3=other, v1=one, v2=one))
    _wait(lambda: (_view_serial(state, "v1") or 0) > 0)
    _resign(state, "IN", "v1")
    served = _view_serial(state, "v2") or 0
    driver.apply_config(bundle(v3=other, v1=one, v2=other))
    _wait(lambda: (_view_serial(state, "v2") or 0) > served)
    now = _view_serial(state, "v2") or 0
    check("the moved view's serial went on", now > served, f"{served} -> {now}")
    _stop(driver)


def main() -> int:
    from spatium_dns_agent.drivers import bind9

    # The image entrypoint's work, which this check runs without.
    Path(bind9.DNSSEC_KEY_DIR).mkdir(parents=True, exist_ok=True)
    for step in (restarts, views, moves, shared_views):
        state = Path(
            tempfile.mkdtemp(prefix="signed-", dir="/var/lib/spatium-dns-agent")
        )
        _rndc_keys(state)
        try:
            step(state)
        finally:
            subprocess.run(["pkill", "-9", "named"], check=False)
            time.sleep(1)
            shutil.rmtree(state, ignore_errors=True)
    print(f"\n{'FAILED: ' + ', '.join(_FAILURES) if _FAILURES else 'all passed'}")
    return 1 if _FAILURES else 0


if __name__ == "__main__":
    sys.exit(main())
