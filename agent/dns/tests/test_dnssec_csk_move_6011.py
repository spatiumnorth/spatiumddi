"""#6011 -- a signed zone moved from KSK + ZSK to one CSK must not end up
unsigned: the transition policy the render gives it, the ``rndc sign`` that has
the CSK sign every name, and the watch that signs a zone again which is already
served without signatures.

What named does with these (which key signs what, and when) was measured
against BIND 9.20.30; these tests pin what the agent does.
"""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any

import dns.message
import pytest

from spatium_dns_agent import dnssec_guard as guard_mod
from spatium_dns_agent.drivers import bind9
from spatium_dns_agent.drivers.bind9 import Bind9Driver

ECDSA = 13
OLD_KSK, OLD_ZSK, CSK = 11111, 22222, 33333


def _state_file(
    key_dir: Path,
    zone: str,
    tag: int,
    *,
    ksk: bool,
    zsk: bool,
    goal: str = "omnipresent",
    dnskey: str = "omnipresent",
) -> None:
    (key_dir / f"K{zone}.+013+{tag}.state").write_text(
        f"; This is the state of key {tag}, for {zone}.\n"
        f"Algorithm: {ECDSA}\n"
        f"KSK: {'yes' if ksk else 'no'}\n"
        f"ZSK: {'yes' if zsk else 'no'}\n"
        f"DNSKEYState: {dnskey}\n"
        f"GoalState: {goal}\n"
    )


def _split_keys(key_dir: Path, zone: str, **ksk: str) -> None:
    _state_file(key_dir, zone, OLD_KSK, ksk=True, zsk=False, **ksk)
    _state_file(key_dir, zone, OLD_ZSK, ksk=False, zsk=True)


def _zone(name: str, policy: str | None) -> dict[str, Any]:
    return {
        "id": name,
        "name": name,
        "type": "primary",
        "ttl": 3600,
        "forwarders": [],
        "forward_only": True,
        "view_name": None,
        "records": [],
        "dnssec_enabled": True,
        "dnssec_policy_name": policy,
    }


def _render(tmp_path: Path, *zones: dict[str, Any], policies: list | None = None) -> str:
    driver = Bind9Driver(state_dir=tmp_path)
    driver.render({"options": {}, "zones": list(zones), "dnssec_policies": policies or []})
    return (tmp_path / "rendered.new" / "named.conf").read_text()


@pytest.fixture
def key_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    path = tmp_path / "keys"
    path.mkdir()
    monkeypatch.setattr(bind9, "DNSSEC_KEY_DIR", str(path))
    return path


# ── the transition policy ─────────────────────────────────────────────────


@pytest.mark.parametrize("policy", [None, "onekey"])
def test_move_to_a_csk_keeps_the_ksk_until_the_zsk_is_gone(
    tmp_path: Path, key_dir: Path, policy: str | None
) -> None:
    _split_keys(key_dir, "ex.com")
    # A custom CSK policy renders its own line (#5560's ``key_mode: csk``); the
    # built-in default is named without a definition.
    block = (
        'dnssec-policy "onekey" {\n    keys {\n'
        "        csk lifetime unlimited algorithm ecdsap256sha256;\n    };\n};\n"
    )
    custom: list[dict[str, Any]] = []
    with pytest.MonkeyPatch.context() as mp:
        if policy:
            custom = [{"name": "onekey"}]
            mp.setattr(bind9, "_render_dnssec_policies", lambda ps: block if ps else "")
        conf = _render(tmp_path, _zone("ex.com.", policy), policies=custom)

    name = f"spatium-csk-move--{policy or 'default'}"
    assert f'dnssec-policy "{name}"; inline-signing yes;' in conf
    body = conf.split(f'dnssec-policy "{name}" {{')[1].split("};\n};")[0]
    assert "ksk lifetime unlimited algorithm ecdsap256sha256;" in body
    assert "zsk lifetime" not in body
    assert "csk lifetime unlimited algorithm ecdsap256sha256;" in body


def test_only_the_zones_mid_move_take_the_transition(tmp_path: Path, key_dir: Path) -> None:
    _split_keys(key_dir, "moving.com")
    # Retiring already: moved by an agent without the fix.
    _split_keys(key_dir, "retiring.com", goal="hidden")
    # The ZSK has left the DNSKEY set: the move is over.
    _state_file(key_dir, "done.com", OLD_KSK, ksk=True, zsk=False)
    _state_file(key_dir, "done.com", OLD_ZSK, ksk=False, zsk=True, goal="hidden", dnskey="hidden")
    names = ["moving.com.", "retiring.com.", "done.com.", "fresh.com."]
    conf = _render(tmp_path, *[_zone(n, None) for n in names])

    stanzas = {n: conf.split(f'zone "{n.rstrip(".")}')[1].split("\n")[0] for n in names}
    assert "spatium-csk-move--default" in stanzas["moving.com."]
    for n in names[1:]:
        assert 'dnssec-policy "default";' in stanzas[n]


def test_a_split_policy_takes_no_transition(tmp_path: Path, key_dir: Path) -> None:
    _split_keys(key_dir, "ex.com")
    conf = _render(
        tmp_path, _zone("ex.com.", "two"), policies=[{"name": "two", "zsk_lifetime_days": 90}]
    )
    assert "spatium-csk-move--" not in conf


def test_the_transition_lasts_until_the_zsk_has_left(tmp_path: Path, key_dir: Path) -> None:
    _split_keys(key_dir, "ex.com")
    driver = Bind9Driver(state_dir=tmp_path)
    driver.render({"options": {}, "zones": [_zone("ex.com.", None)]})
    name = bind9._zone_key_name("ex.com.")
    assert driver.csk_move_zones() == {name}
    assert not driver.csk_moves_finished()
    _state_file(key_dir, "ex.com", OLD_ZSK, ksk=False, zsk=True, goal="hidden", dnskey="hidden")
    assert driver.csk_moves_finished() == {name}


# ── signing every name mid-move ───────────────────────────────────────────

STATUS = """dnssec-policy: spatium-csk-move--default

key: 11111 (ECDSAP256SHA256), KSK
  - goal:           omnipresent
  - dnskey:         omnipresent
  - key rrsig:      omnipresent

key: 22222 (ECDSAP256SHA256), ZSK
  - goal:           hidden
  - dnskey:         omnipresent
  - zone rrsig:     unretentive

key: 33333 (ECDSAP256SHA256), CSK
  - goal:           omnipresent
  - dnskey:         {dnskey}
  - zone rrsig:     {zone}
"""


@pytest.mark.parametrize(
    "dnskey, zone, ready",
    [
        ("omnipresent", "rumoured", True),
        ("omnipresent", "omnipresent", True),
        # Not yet in every resolver's cache.
        ("rumoured", "rumoured", False),
        # ``rndc sign`` here removes the CSK's own signatures.
        ("omnipresent", "hidden", False),
    ],
)
def test_the_csk_is_told_to_sign_once_it_is_ready(dnskey: str, zone: str, ready: bool) -> None:
    named, clock = Named(), Clock()
    named.bare, named.csk_dnskey, named.csk_zone = False, dnskey, zone
    g, _ = _guard(named, clock, view="v1")
    g.driver.moving = frozenset({bind9._zone_key_name("ex.com")})
    _run(g, clock, 600)
    signs = [c for c in named.calls if c[0] == "sign"]
    assert signs == ([("sign", "ex.com", "IN", "v1")] if ready else [])


def test_a_zone_that_is_not_mid_move_is_never_signed() -> None:
    named, clock = Named(), Clock()
    named.bare = False
    g, _ = _guard(named, clock)
    _run(g, clock, 600)
    assert named.calls == []


# ── the watch ─────────────────────────────────────────────────────────────


class Named:
    """What the watch asks of named."""

    def __init__(self) -> None:
        self.csk_dnskey, self.csk_zone = "omnipresent", "rumoured"
        self.bare = True
        self.pending = False
        self.serial, self.signing = 1, True
        self.calls: list[tuple[str, ...]] = []

    def query(self, *_args: Any) -> Any:
        """The SOA answer; a signer at work moves the serial."""
        self.serial += 1 if self.signing else 0
        soa = f"ex.com. 60 IN SOA ns.ex.com. h.ex.com. {self.serial} 3600 600 86400 60"
        return _answer(answer=soa)

    def rndc(self, *args: str) -> tuple[int, str, str]:
        self.calls.append(args)
        if args[:2] == ("dnssec", "-status"):
            return 0, STATUS.format(dnskey=self.csk_dnskey, zone=self.csk_zone), ""
        return 0, "Signing with key 33333/13\n" if self.pending else "Done signing\n", ""


class Clock:
    now = 0.0

    def __call__(self) -> float:
        return self.now


class Driver:
    finished: frozenset[str] = frozenset()
    moving: frozenset[str] = frozenset()
    retired = True

    def __init__(self) -> None:
        #: What the watch told it about each zone's signatures (#6139).
        self.signatures: list[tuple[str, bool]] = []

    def note_zone_signatures(self, zone: str, _view: str | None, present: bool) -> None:
        self.signatures.append((zone, present))

    def has_retired_key(self, _zone_name: str) -> bool:
        return self.retired

    def csk_move_zones(self) -> frozenset[str]:
        return self.moving

    def csk_moves_finished(self) -> frozenset[str]:
        return self.finished


def _guard(named: Named, clock: Clock, view: str | None = None, runs: bool = True):
    """``runs``: whether the sync thread carries out what is asked for."""
    asked: list[list[tuple[str, str | None]]] = []

    def resign(zones: list[tuple[str, str | None]]) -> None:
        asked.append(zones)
        if runs:
            g.resigned(zones)

    g = guard_mod.DnssecGuard(Driver(), lambda: (None, []), resign=resign, clock=clock)
    g.targets = lambda: [guard_mod.Target("ex.com", view)]  # type: ignore[method-assign]
    g.is_bare = lambda _t: named.bare  # type: ignore[method-assign]
    g._rndc = named.rndc  # type: ignore[method-assign]
    g._query = named.query  # type: ignore[method-assign]
    return g, asked


def _run(g: guard_mod.DnssecGuard, clock: Clock, seconds: float, step: float = 5.0) -> None:
    end = clock.now + seconds
    while clock.now < end:
        g.check()
        clock.now += step


def test_a_start_is_told_which_zones_are_without_signatures() -> None:
    """#6139: a start keeps a zone's signed copy, so it has to know which
    copies have none."""
    named, clock = Named(), Clock()
    g, asked = _guard(named, clock)
    _run(g, clock, 90)
    assert asked and g.driver.signatures == [("ex.com", False)]
    named.bare = False
    g.check()
    assert g.driver.signatures[-1] == ("ex.com", True)


def test_a_signed_zone_is_left_alone() -> None:
    named, clock = Named(), Clock()
    named.bare = False
    g, asked = _guard(named, clock)
    _run(g, clock, 600)
    assert asked == [] and named.calls == [] and g.unsigned == ()


def test_a_zone_being_signed_is_not_called_unsigned() -> None:
    named, clock = Named(), Clock()
    named.pending = True
    g, asked = _guard(named, clock)
    _run(g, clock, 600)
    assert asked == [] and g.unsigned == ()


def test_signing_work_that_never_finishes_does_not_hold_the_repair_back() -> None:
    named, clock = Named(), Clock()
    named.pending, named.signing = True, False
    g, asked = _guard(named, clock)
    _run(g, clock, 90)
    assert asked == [[("ex.com", None)]]


def test_a_serial_that_keeps_moving_holds_the_repair_back_only_so_long() -> None:
    named, clock = Named(), Clock()
    named.pending = True
    g, asked = _guard(named, clock)
    _run(g, clock, guard_mod.PENDING_MAX_SECONDS + 120)
    assert asked == [[("ex.com", None)]]


def test_a_large_first_signing_is_never_started_over() -> None:
    named, clock = Named(), Clock()
    named.pending = True
    g, asked = _guard(named, clock)
    g.driver.retired = False  # type: ignore[attr-defined]
    _run(g, clock, guard_mod.PENDING_MAX_SECONDS * 4, step=15)
    assert asked == []


def test_an_unsigned_zone_is_signed_again_and_reported_if_that_fails() -> None:
    named, clock = Named(), Clock()
    g, asked = _guard(named, clock, view="v1")
    g.check()
    assert asked == [], "one look is not enough"
    _run(g, clock, 45)
    assert asked == [[("ex.com", "v1")]]
    assert g.unsigned == ()
    _run(g, clock, 60)
    assert g.unsigned == ("ex.com (view v1)",)
    _run(g, clock, 3600)
    assert 3 <= len(asked) <= 8, "retried, backing off"
    named.bare = False
    _run(g, clock, 60)
    assert g.unsigned == ()
    assert not any(c[0] == "sign" for c in named.calls), "rndc sign breaks the parent's DS"


def test_a_finished_step_one_asks_for_a_render() -> None:
    renders: list[int] = []
    clock = Clock()
    g = guard_mod.DnssecGuard(Driver(), lambda: (None, []), lambda: renders.append(1), clock=clock)
    g.check()
    assert renders == []
    g.driver.finished = frozenset({"a"})
    _run(g, clock, 300)
    assert renders == [1]
    # A zone that finishes later does not wait out the retry.
    g.driver.finished = frozenset({"a", "b"})
    _run(g, clock, 60)
    assert renders == [1, 1]


# ── what counts as unsigned ───────────────────────────────────────────────


def _answer(rcode: str = "NOERROR", answer: str = "", authority: str = "") -> Any:
    lines = ["id 1", "opcode QUERY", f"rcode {rcode}", "flags QR AA"]
    lines += [";QUESTION", "ex.com. IN A", ";ANSWER", answer, ";AUTHORITY", authority]
    # A blank line would end the message.
    return dns.message.from_text("\n".join(line for line in lines if line) + "\n")


_A = "www.ex.com. 60 IN A 192.0.2.1"
_SIG = "{name} 60 IN RRSIG {covers} 13 2 60 20300101000000 20200101000000 1 ex.com. AAAA"


@pytest.mark.parametrize(
    "answer, bare",
    [
        (_answer(answer=_A), True),
        (_answer(answer=_A + "\n" + _SIG.format(name="www.ex.com.", covers="A")), False),
        # The apex was signed again by a later change, the denial chain was not.
        (_answer("NXDOMAIN", authority=_SIG.format(name="ex.com.", covers="SOA")), True),
        (_answer("NXDOMAIN", authority=_SIG.format(name="ex.com.", covers="NSEC")), False),
        # An overloaded or half-loaded named: unknown, never "unsigned".
        (_answer("SERVFAIL"), False),
        (_answer("REFUSED"), False),
    ],
)
def test_what_counts_as_unsigned(answer: Any, bare: bool) -> None:
    assert guard_mod.unsigned_answer(answer) is bare


def test_the_records_asked_for_are_ones_a_signed_zone_signs() -> None:
    records = [
        {"name": "@", "type": "NS", "value": "ns"},
        {"name": "@", "type": "A", "value": "192.0.2.1"},
        {"name": "sub", "type": "NS", "value": "ns.sub"},
        {"name": "ns.sub", "type": "A", "value": "192.0.2.2"},
        {"name": "*", "type": "TXT", "value": "x"},
        {"name": "www", "type": "A", "value": "192.0.2.3"},
        {"name": "mail", "type": "MX", "value": "www"},
    ]
    assert guard_mod.probe_records("ex.com", records) == (
        ("www.ex.com", "A"),
        ("mail.ex.com", "MX"),
    )


# ── signing again from the raw zone ───────────────────────────────────────


def test_resign_takes_the_zone_out_and_puts_it_back(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    driver = Bind9Driver(state_dir=tmp_path)
    rendered = tmp_path / "rendered"
    rendered.mkdir()
    db, other = rendered / "ex.com.db", rendered / "other.com.db"
    conf = rendered / "named.conf"
    text = (
        f'zone "ex.com" {{ type master; file "{db}"; dnssec-policy "default"; }};\n'
        f'zone "other.com" {{ type master; file "{other}"; }};\n'
    )
    conf.write_text(text)
    for suffix in ("", ".signed", ".signed.jnl", ".jnl"):
        Path(f"{db}{suffix}").write_text("x")
    seen: list[tuple[str, ...]] = []
    configs: list[str] = []

    def rndc(_base: list[str], *args: str) -> tuple[int, str, str]:
        seen.append(args)
        if args == ("reconfig",):
            configs.append(conf.read_text())
        if args[0] == "zonestatus":
            return 0, "serial: 5\nsigned serial: 41\n", ""
        return 0, "", ""

    monkeypatch.setattr(bind9, "_rndc_run", rndc)
    driver.resign_from_raw([("ex.com", None)])

    assert "ex.com" not in configs[0] and "other.com" in configs[0]
    assert configs[1] == text == conf.read_text()
    assert db.exists() and Path(f"{db}.jnl").exists(), "the raw zone and its updates stay"
    assert not Path(f"{db}.signed").exists() and not Path(f"{db}.signed.jnl").exists()
    assert ("signing", "-serial", "42", "ex.com") in seen
    assert not any(c[0] == "sign" for c in seen)


# ── reporting and re-rendering ────────────────────────────────────────────


def test_unsigned_zones_reach_the_server_row_and_clear(tmp_path: Path) -> None:
    from spatium_dns_agent.config_apply import STATUS_OK, ApplyStatus
    from spatium_dns_agent.sync import SyncLoop

    loop = SyncLoop.__new__(SyncLoop)
    loop.apply_status = ApplyStatus(status=STATUS_OK, etag="e")
    loop._unsigned_status, loop._live_etag = None, "e"
    loop.heartbeat = type("H", (), {"config_apply": None, "daemon_status": {"status": "ok"}})()
    loop.dnssec_guard = type("G", (), {"unsigned": ("ex.com",)})()
    loop._report_unsigned_zones()
    assert loop.apply_status is not None and "ex.com" in str(loop.apply_status)
    loop.dnssec_guard.unsigned = ()
    loop._report_unsigned_zones()
    assert "ex.com" not in str(loop.apply_status)


def test_a_finished_move_applies_an_unchanged_bundle_again() -> None:
    import threading

    from spatium_dns_agent.sync import SyncLoop

    loop = SyncLoop.__new__(SyncLoop)
    loop._rerender_wanted = threading.Event()
    loop._current_etag, loop._current_structural_etag = "a", "b"
    loop._take_rerender()
    assert loop._current_etag == "a"
    loop.request_rerender()
    loop._take_rerender()
    assert (loop._current_etag, loop._current_structural_etag) == (None, None)


def test_a_resign_runs_on_the_apply_thread() -> None:
    import threading

    from spatium_dns_agent.sync import SyncLoop

    done: list[Any] = []
    loop = SyncLoop.__new__(SyncLoop)
    loop._resign_wanted, loop._resign_lock = set(), threading.Lock()
    loop.driver = type("D", (), {"resign_from_raw": lambda _s, z: done.append(z)})()
    loop.request_resign([("ex.com", None)])
    assert done == []
    loop._take_resign()
    loop._take_resign()
    assert done == [[("ex.com", None)]]


# ── found in review ───────────────────────────────────────────────────────


@pytest.mark.parametrize("policy", ["s", "sec", "dns", "policy"])
def test_a_policy_named_like_the_keyword_keeps_the_keyword(policy: str) -> None:
    block = (
        f'dnssec-policy "{policy}" {{\n    keys {{\n'
        "        csk lifetime unlimited algorithm ecdsap256sha256;\n    };\n};\n"
    )
    move = bind9._csk_move_policy(block)
    assert move is not None
    assert move[0].startswith(f'dnssec-policy "spatium-csk-move--{policy}" {{\n')


def _targets(tmp_path: Path, bundle: dict[str, Any]) -> list[str]:
    driver = Bind9Driver(state_dir=tmp_path)
    views = [None] if not bundle.get("views") else [v["name"] for v in bundle["views"]]
    driver.rendered_zone_views = lambda: [  # type: ignore[method-assign]
        (z["name"].rstrip("."), view)
        for view in views
        for z in bundle["zones"]
        if z["view_name"] == view
    ]
    driver.daemon_running = lambda: True  # type: ignore[method-assign]
    g = guard_mod.DnssecGuard(driver, lambda: (bundle, [v for v in views if v]))
    return [t.label for t in g.targets()]


@pytest.mark.parametrize("other", [{"dnssec_enabled": False}, {"type": "secondary"}])
def test_a_view_that_does_not_sign_a_name_is_not_watched(
    tmp_path: Path, other: dict[str, Any]
) -> None:
    signed = {**_zone("ex.com.", None), "view_name": "lan"}
    plain = {**_zone("ex.com.", None), "view_name": "wan", **other}
    bundle = {"zones": [signed, plain], "views": [{"name": "lan"}, {"name": "wan"}]}
    assert _targets(tmp_path, bundle) == ["ex.com (view lan)"]


def test_a_delegation_heavy_zone_is_not_quadratic() -> None:
    records = [
        r
        for i in range(20000)
        for r in (
            {"name": f"d{i}", "type": "NS", "value": f"ns.d{i}"},
            {"name": f"ns.d{i}", "type": "A", "value": "192.0.2.1"},
        )
    ] + [{"name": "www", "type": "A", "value": "192.0.2.2"}]
    started = time.monotonic()
    assert guard_mod.probe_records("ex.com", records) == (("www.ex.com", "A"),)
    assert time.monotonic() - started < 2.0


def test_a_queued_resign_is_not_counted_as_a_failed_one() -> None:
    named, clock = Named(), Clock()
    g, asked = _guard(named, clock, runs=False)
    # The sync thread is busy: nothing runs what was asked for.
    _run(g, clock, 600)
    assert len(asked) == 1 and g.unsigned == ()
    g.resigned(asked[0])
    _run(g, clock, 45)
    assert len(asked) == 2 and g.unsigned == ("ex.com",)


def test_the_apply_thread_says_when_a_resign_has_run() -> None:
    import threading

    from spatium_dns_agent.sync import SyncLoop

    def fail(_self: Any, _zones: Any) -> None:
        raise RuntimeError("named is not answering")

    ran: list[Any] = []
    loop = SyncLoop.__new__(SyncLoop)
    loop._resign_wanted, loop._resign_lock = set(), threading.Lock()
    loop.driver = type("D", (), {"resign_from_raw": fail})()
    loop.dnssec_guard = type("G", (), {"resigned": lambda _s, z: ran.append(z)})()
    loop.request_resign([("ex.com", None)])
    loop._take_resign()
    assert ran == [[("ex.com", None)]]


def test_resign_moves_the_serial_of_every_copy_it_takes_and_no_other(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    driver = Bind9Driver(state_dir=tmp_path)
    rendered = tmp_path / "rendered"
    rendered.mkdir()
    lan, dmz, wan = (rendered / f"{v}.db" for v in ("lan", "dmz", "wan"))
    for db in (lan, dmz, wan):
        Path(f"{db}.signed").write_text("x")
    signed = 'dnssec-policy "default"; inline-signing yes; '
    text = (
        f'view "lan" {{\n    zone "ex.com" {{ type master; file "{lan}"; {signed}}};\n}};\n'
        f'view "guest" {{\n    zone "ex.com" {{ in-view "lan"; }};\n}};\n'
        f'view "dmz" {{\n    zone "ex.com" {{ type master; file "{dmz}"; {signed}}};\n}};\n'
        f'view "wan" {{\n    zone "ex.com" {{ type master; file "{wan}"; }};\n}};\n'
        f'view "wan2" {{\n    zone "ex.com" {{ in-view "wan"; }};\n}};\n'
    )
    conf = rendered / "named.conf"
    conf.write_text(text)
    seen: list[tuple[str, ...]] = []
    configs: list[str] = []

    def rndc(_base: list[str], *args: str) -> tuple[int, str, str]:
        seen.append(args)
        if args == ("reconfig",):
            configs.append(conf.read_text())
        if args[0] == "zonestatus":
            return 0, "serial: 5\nsigned serial: 41\n", ""
        return 0, "", ""

    monkeypatch.setattr(bind9, "_rndc_run", rndc)
    driver.resign_from_raw([("ex.com", "lan")])

    assert 'file "' + str(lan) not in configs[0] and 'file "' + str(dmz) not in configs[0]
    assert 'in-view "lan"' not in configs[0], "a reference to nothing is refused"
    assert str(wan) in configs[0] and 'in-view "wan"' in configs[0]
    assert configs[1] == text
    assert {a[3:] for a in seen if a[:2] == ("signing", "-serial")} == {
        ("ex.com", "in", "lan"),
        ("ex.com", "in", "dmz"),
    }
    assert Path(f"{wan}.signed").exists() and not Path(f"{dmz}.signed").exists()


def test_resign_leaves_a_zone_the_live_config_no_longer_signs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    driver = Bind9Driver(state_dir=tmp_path)
    (tmp_path / "rendered").mkdir()
    text = f'zone "ex.com" {{ type master; file "{tmp_path}/ex.com.db"; }};\n'
    (tmp_path / "rendered" / "named.conf").write_text(text)
    seen: list[tuple[str, ...]] = []
    monkeypatch.setattr(bind9, "_rndc_run", lambda _b, *a: seen.append(a) or (0, "", ""))
    driver.resign_from_raw([("ex.com", None)])
    assert seen == []
