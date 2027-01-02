"""Readiness of a DNS pod is this boot's claim, not the previous run's (#5596).

Covers the ready marker (cleared at start, stamped only after apply + the
daemon serving), the BIND9 health zone render, the query-log shipper's probe
filter, the SIGTERM drain, and the ``spatium-dns-ready`` probe script.
"""

from __future__ import annotations

import os
import re
import stat
import subprocess
import threading
from pathlib import Path
from typing import Any

import pytest

from spatium_dns_agent import supervisor, sync
from spatium_dns_agent.config import AgentConfig
from spatium_dns_agent.drivers import bind9
from spatium_dns_agent.drivers.bind9 import HEALTH_ZONE, Bind9Driver
from spatium_dns_agent.query_log_shipper import QueryLogShipper, is_health_probe_line

SCRIPT = Path(__file__).resolve().parents[1] / "images" / "spatium-dns-ready.sh"


# ── ready marker ──────────────────────────────────────────────────────────


class _Driver:
    def __init__(self, serving: bool) -> None:
        self.serving = serving
        self.waits: list[float] = []

    def wait_until_serving(self, timeout_s: float) -> bool:
        self.waits.append(timeout_s)
        return self.serving


def test_clear_ready_marker_removes_a_stale_marker(tmp_path: Path) -> None:
    (tmp_path / ".ready").touch()
    sync.clear_ready_marker(tmp_path)
    assert not (tmp_path / ".ready").exists()
    sync.clear_ready_marker(tmp_path)  # absent: nothing to take back, no raise


def test_marker_is_withheld_until_the_daemon_serves(tmp_path: Path) -> None:
    drv = _Driver(serving=False)
    sync._touch_ready_marker(tmp_path, drv)  # type: ignore[arg-type]
    assert not (tmp_path / ".ready").exists()

    drv.serving = True
    sync._touch_ready_marker(tmp_path, drv)  # type: ignore[arg-type]
    assert (tmp_path / ".ready").exists()


def test_a_stamped_marker_does_not_wait_again(tmp_path: Path) -> None:
    (tmp_path / ".ready").touch()
    drv = _Driver(serving=False)
    sync._touch_ready_marker(tmp_path, drv)  # type: ignore[arg-type]
    assert drv.waits == []


def test_supervisor_clears_the_marker_before_anything_starts(
    agent_cfg: AgentConfig, monkeypatch
) -> None:
    (agent_cfg.state_dir / ".ready").touch()
    seen: list[bool] = []

    def boom(cfg: AgentConfig) -> Any:
        seen.append((cfg.state_dir / ".ready").exists())
        raise RuntimeError("stop here")

    monkeypatch.setattr(supervisor, "ensure_token", boom)
    with pytest.raises(RuntimeError):
        supervisor.run(agent_cfg)
    assert seen == [False]


def test_bind9_serving_means_the_health_zone_answers_noerror(tmp_path: Path, monkeypatch) -> None:
    asked: list[str] = []

    class _Resp:
        def __init__(self, rc: int) -> None:
            self._rc = rc

        def rcode(self) -> int:
            return self._rc

    answers = iter([2, 5, 0])  # SERVFAIL while the RPZ loads, REFUSED, then NOERROR

    def udp(msg: Any, where: str, timeout: float = 0, **kw: Any) -> _Resp:
        asked.append(str(msg.question[0].name))
        return _Resp(next(answers))

    monkeypatch.setattr(bind9.dns.query, "udp", udp)
    monkeypatch.setattr(bind9.time, "sleep", lambda s: None)

    monkeypatch.setattr(Bind9Driver, "daemon_running", lambda self: True)
    assert Bind9Driver(tmp_path).wait_until_serving(30.0) is True
    assert asked == [HEALTH_ZONE] * 3


def test_bind9_nxdomain_from_an_operator_rpz_entry_counts_as_serving(
    tmp_path: Path, monkeypatch
) -> None:
    class _Resp:
        def rcode(self) -> int:
            return 3  # a ``*.invalid`` RPZ entry rewrote the probe

    monkeypatch.setattr(bind9.dns.query, "udp", lambda *a, **kw: _Resp())
    monkeypatch.setattr(Bind9Driver, "daemon_running", lambda self: True)
    assert Bind9Driver(tmp_path).wait_until_serving(5.0) is True


def test_stamp_is_retried_by_the_tick_while_the_control_plane_is_down(
    agent_cfg: AgentConfig,
) -> None:
    """Applied from cache, API unreachable: the first serving check times out,
    a later supervisor tick stamps (no further apply is coming to retry on)."""
    drv = _Driver(serving=False)
    loop = object.__new__(sync.SyncLoop)
    loop.cfg = agent_cfg
    loop.driver = drv  # type: ignore[assignment]
    loop._ready_pending = False

    loop._stamp_ready()  # the cache apply; wait_until_serving timed out
    assert not (agent_cfg.state_dir / ".ready").exists()
    loop.retry_ready_marker()  # still not serving
    assert not (agent_cfg.state_dir / ".ready").exists()

    drv.serving = True
    loop.retry_ready_marker()  # a later tick
    assert (agent_cfg.state_dir / ".ready").exists()
    n = len(drv.waits)
    loop.retry_ready_marker()  # stamped: nothing left to do
    assert len(drv.waits) == n


def test_bind9_not_serving_in_time_is_false(tmp_path: Path, monkeypatch) -> None:
    def udp(*a: Any, **kw: Any) -> Any:
        raise OSError("refused")

    monkeypatch.setattr(bind9.dns.query, "udp", udp)
    monkeypatch.setattr(bind9.time, "sleep", lambda s: None)
    clock = iter(range(0, 1000, 5))
    monkeypatch.setattr(bind9.time, "monotonic", lambda: float(next(clock)))

    monkeypatch.setattr(Bind9Driver, "daemon_running", lambda self: True)
    assert Bind9Driver(tmp_path).wait_until_serving(12.0) is False


# ── BIND9 health zone ─────────────────────────────────────────────────────


def _zone(name: str, view: str | None = None) -> dict:
    return {
        "id": name,
        "name": name,
        "type": "primary",
        "ttl": 3600,
        "forwarders": [],
        "forward_only": True,
        "view_name": view,
        "records": [],
    }


def _conf(tmp_path: Path, bundle: dict) -> str:
    Bind9Driver(state_dir=tmp_path).render(bundle)
    return (tmp_path / "rendered.new" / "named.conf").read_text()


def test_flat_render_has_the_health_zone(tmp_path: Path) -> None:
    conf = _conf(tmp_path, {"options": {}, "zones": [], "blocklists": []})
    m = re.search(r'zone "health\.spatium\.invalid\." \{([^\n]*)\};', conf)
    assert m, conf
    body = m.group(1)
    assert "allow-query { localhost; }" in body
    assert "allow-transfer { none; }" in body
    assert "notify no" in body
    text = (tmp_path / "rendered.new" / "health" / "health.db").read_text()
    assert '@ IN TXT "ok"' in text
    assert "@ IN SOA" in text and "@ IN NS" in text
    # Not in the zone tree the walkers (reload / serials / ingest) read.
    assert not (tmp_path / "rendered.new" / "zones" / "health.spatium.invalid.db").exists()


def test_every_view_has_the_health_zone_and_it_is_not_in_the_rpz(
    tmp_path: Path,
) -> None:
    bundle = {
        "options": {},
        "views": [
            {"id": "v1", "name": "a", "match_clients": ["10.0.0.0/8"], "order": 0},
            {"id": "v2", "name": "b", "match_clients": ["any"], "order": 1},
        ],
        "zones": [_zone("example.com.", "a"), _zone("example.com.", "b")],
        "blocklists": [
            {
                "id": "bl",
                "view_name": None,
                "rpz_zone_name": "rpz.spatium.",
                "entries": [{"domain": "bad.example.", "action": "nxdomain"}],
            }
        ],
    }
    conf = _conf(tmp_path, bundle)
    a = conf.split('view "a" {', 1)[1].split('view "b" {', 1)[0]
    b = conf.split('view "b" {', 1)[1]
    assert a.count(f'zone "{HEALTH_ZONE}"') == 1
    assert b.count(f'zone "{HEALTH_ZONE}"') == 1
    rpz_files = list((tmp_path / "rendered.new" / "zones").rglob("rpz*.db"))
    assert rpz_files
    assert all("health.spatium.invalid" not in f.read_text() for f in rpz_files)


def test_an_operator_zone_of_that_name_keeps_the_name(tmp_path: Path) -> None:
    conf = _conf(
        tmp_path,
        {"options": {}, "zones": [_zone("health.spatium.invalid.")], "blocklists": []},
    )
    assert conf.count('zone "health.spatium.invalid."') == 1
    assert "health/health.db" not in conf


# ── query-log shipper ─────────────────────────────────────────────────────

_BIND = "client @0x7f1 {ip}#43210 ({name}): query: {name} IN TXT +E(0) (127.0.0.1)"
_PDNS = "Remote {ip}:43210 wants '{name}|TXT', do: 0, bufsize 1232"


@pytest.mark.parametrize("fmt", [_BIND, _PDNS])
def test_probe_line_is_dropped_only_for_loopback_and_the_health_name(fmt: str) -> None:
    probe = "health.spatium.invalid"
    assert is_health_probe_line(fmt.format(ip="127.0.0.1", name=probe))
    assert is_health_probe_line(fmt.format(ip="::1", name=probe))
    # Another client asking for that name, or loopback asking for anything
    # else, is ordinary traffic and is shipped.
    assert not is_health_probe_line(fmt.format(ip="10.1.2.3", name=probe))
    assert not is_health_probe_line(fmt.format(ip="127.0.0.1", name="example.com"))


# With views the probe is signed; this is the line named wrote on the
# ddi-pg walk of #5601 (case 3).
_BIND_SIGNED = (
    "13-Dec-2026 02:16:25.218 queries: info: client @0x7fc3a0c32020 "
    "{ip}#36448/key {key} ({name}): view V-in: query: {name} IN TXT +E(0)SK (127.0.0.1)"
)


def test_signed_probe_line_in_a_view_is_dropped() -> None:
    probe = "health.spatium.invalid"
    assert is_health_probe_line(
        _BIND_SIGNED.format(ip="127.0.0.1", key="spatium-health-1", name=probe)
    )
    assert is_health_probe_line(_BIND_SIGNED.format(ip="::1", key="spatium-health-12", name=probe))
    # Signed by another key, from another client, or for another name: shipped.
    assert not is_health_probe_line(_BIND_SIGNED.format(ip="127.0.0.1", key="xfer-key", name=probe))
    assert not is_health_probe_line(
        _BIND_SIGNED.format(ip="10.1.2.3", key="spatium-health-1", name=probe)
    )
    assert not is_health_probe_line(
        _BIND_SIGNED.format(ip="127.0.0.1", key="spatium-health-1", name="example.com")
    )


def test_shipper_does_not_buffer_the_probe(agent_cfg: AgentConfig, tmp_path: Path) -> None:
    log = tmp_path / "q.log"
    lines = [
        _BIND.format(ip="127.0.0.1", name="health.spatium.invalid"),
        _BIND.format(ip="127.0.0.1", name="example.com"),
        _BIND.format(ip="10.1.2.3", name="health.spatium.invalid"),
    ]
    log.write_text("\n".join(lines) + "\n")
    sh = QueryLogShipper(agent_cfg, ["t"], path=str(log))
    sh._fh = log.open("r")
    sh._read_available()
    assert sh._buffer == lines[1:]


# ── SIGTERM drain ─────────────────────────────────────────────────────────


def test_bind9_stop_is_rndc_halt_then_wait(tmp_path: Path, monkeypatch) -> None:
    drv = Bind9Driver(tmp_path)
    drv.daemon_pid = 4242
    alive = [True, True, False]
    monkeypatch.setattr(
        Bind9Driver, "daemon_running", lambda self: alive.pop(0) if alive else False
    )
    calls: list[tuple[str, ...]] = []

    def rndc(base: list[str], *args: str) -> tuple[int, str, str]:
        calls.append(args)
        return 0, "", ""

    monkeypatch.setattr(bind9, "_rndc_run", rndc)
    monkeypatch.setattr(bind9.time, "sleep", lambda s: None)
    kills: list[Any] = []
    monkeypatch.setattr(os, "kill", lambda *a: kills.append(a))

    assert drv.stop_daemon(5.0) is True
    # halt, not stop: stop dumps dynamic zones and frees memory, seconds in
    # which named no longer answers but the pod is still the endpoint.
    assert calls == [("halt",)]
    assert kills == []  # rndc halt sufficed; no SIGKILL-style fallback


def test_a_wedged_rndc_stop_does_not_spend_the_budget_twice(tmp_path: Path, monkeypatch) -> None:
    """``rndc halt`` that times out (10 s) then the SIGTERM wait must fit one
    ``timeout_s`` together, or the drain overruns the pod's grace period."""
    drv = Bind9Driver(tmp_path)
    drv.daemon_pid = 4242
    clock = [0.0]
    monkeypatch.setattr(bind9.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(Bind9Driver, "daemon_running", lambda self: True)

    def rndc(base: list[str], *args: str) -> tuple[int, str, str]:
        clock[0] += 10.0  # rndc's own timeout
        return 1, "", "rndc halt timed out"

    monkeypatch.setattr(bind9, "_rndc_run", rndc)
    waits: list[float] = []

    def fallback(self, timeout_s: float = 30.0) -> bool:  # DriverBase.stop_daemon
        waits.append(timeout_s)
        return False

    monkeypatch.setattr(bind9.DriverBase, "stop_daemon", fallback)
    assert drv.stop_daemon(25.0) is False
    assert waits == [15.0]


def test_stop_falls_back_to_sigterm_when_rndc_fails(tmp_path: Path, monkeypatch) -> None:
    drv = Bind9Driver(tmp_path)
    drv.daemon_pid = 4242
    state = {"alive": True}
    monkeypatch.setattr(Bind9Driver, "daemon_running", lambda self: state["alive"])
    monkeypatch.setattr(bind9, "_rndc_run", lambda base, *a: (1, "", "connection refused"))
    sent: list[tuple[int, int]] = []

    def kill(pid: int, sig: int) -> None:
        sent.append((pid, sig))
        state["alive"] = False

    monkeypatch.setattr(os, "kill", kill)
    assert drv.stop_daemon(5.0) is True
    assert sent and sent[0][0] == 4242


def test_sigterm_during_the_idle_wait_exits_at_once_and_leaves_the_daemon(
    agent_cfg: AgentConfig, monkeypatch
) -> None:
    """#5596: the daemon keeps answering until the container is torn down. The
    handler only leaves a note (it never raises into whatever the main thread
    is doing); the idle wait takes it, so a SIGTERM mid-wait ends the tick
    immediately instead of up to a second later."""
    import signal as _signal
    import time as _time

    from tests.test_supervisor_deferred_start import _ScriptedDriver  # type: ignore[import-not-found]

    drv = _ScriptedDriver(agent_cfg.state_dir)  # its stop_daemon raises if called
    drv.launch()
    quiesce: list[tuple[Any, float]] = []

    class _Idle:
        def __init__(self, *a: Any, **kw: Any) -> None:
            self._stop = threading.Event()
            self.config_apply = None
            self.daemon_status: dict[str, Any] = {}

        def run(self) -> None:
            self._stop.wait()

        def stop(self) -> None:
            self._stop.set()

        def announce(self) -> None: ...

        def goodbye(self) -> None: ...
        def note_orderly_exit(self) -> None: ...
        def retry_ready_marker(self) -> None: ...
        def wait_quiescent(self, thread: Any, timeout_s: float) -> bool:
            quiesce.append((thread, timeout_s))
            return True

    monkeypatch.setattr(supervisor, "ensure_token", lambda cfg: ("id", "tok"))
    monkeypatch.setattr(supervisor, "_select_driver", lambda cfg: drv)
    for n in (
        "HeartbeatClient",
        "SyncLoop",
        "MetricsPoller",
        "QueryLogShipper",
        "RndcStatusPoller",
        "IngestWorker",
        "DnssecGuard",
    ):
        monkeypatch.setattr(supervisor, n, _Idle)
    # The REAL idle wait, widened so only the signal can end it early.
    real_wait = supervisor._idle_wait
    monkeypatch.setattr(supervisor, "_idle_wait", lambda ev, s: real_wait(ev, 30.0))
    saved = _signal.getsignal(_signal.SIGTERM)
    t0 = _time.monotonic()
    threading.Timer(0.3, lambda: os.kill(os.getpid(), 15)).start()
    try:
        assert supervisor.run(agent_cfg) == 0
    finally:
        _signal.signal(_signal.SIGTERM, saved)
    assert _time.monotonic() - t0 < 2.0  # not the 30 s wait, not even a 1 s tick
    assert drv.running  # the daemon was left alone (stop_daemon would have raised)
    assert len(quiesce) == 1  # the exit waited for the sync thread to be idle


def test_the_exit_waits_for_an_apply_in_progress_and_not_for_a_long_poll(
    agent_cfg: AgentConfig,
) -> None:
    import time as _time

    loop = object.__new__(sync.SyncLoop)
    loop._stop = threading.Event()
    loop._fetch_lock = threading.Lock()
    loop._fetching = False

    # An apply writing the fallback cache: the exit waits for it to finish, and
    # the cache is whole when it does.
    cache = agent_cfg.state_dir / "current.json"
    done = threading.Event()

    def applying() -> None:
        part = cache.with_suffix(".tmp")
        part.write_text("{")
        _time.sleep(0.4)  # the apply, mid-write
        part.write_text('{"etag": "x"}')
        part.replace(cache)
        done.set()

    t = threading.Thread(target=applying, daemon=True)
    t.start()
    loop._stop.set()
    t0 = _time.monotonic()
    assert loop.wait_quiescent(t, 5.0) is True
    assert _time.monotonic() - t0 >= 0.3
    assert done.is_set() and cache.read_text() == '{"etag": "x"}'

    # An apply that overruns the bound: reported, not waited for ever.
    release = threading.Event()
    stuck = threading.Thread(target=release.wait, daemon=True)
    stuck.start()
    assert loop.wait_quiescent(stuck, 0.2) is False
    release.set()

    # A pending control-plane long-poll never holds the exit.
    loop._stop = threading.Event()
    assert loop._begin_fetch() is True  # the long-poll starts
    never_answers = threading.Thread(target=threading.Event().wait, daemon=True)
    never_answers.start()
    loop._stop.set()
    t0 = _time.monotonic()
    assert loop.wait_quiescent(never_answers, 20.0) is True
    assert _time.monotonic() - t0 < 1.0
    # And once stopped, no new long-poll (so no new apply) begins.
    loop._end_fetch()
    assert loop._begin_fetch() is False


# ── spatium-dns-ready ─────────────────────────────────────────────────────


def _probe_run(
    tmp_path: Path,
    driver: str,
    dig_status: str | None,
    ready: bool = True,
    mode: str = "startup",
) -> "subprocess.CompletedProcess[bytes]":
    tmp_path.mkdir(parents=True, exist_ok=True)
    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    dig = bindir / "dig"
    if dig_status is None:
        dig.write_text("#!/bin/sh\nexit 9\n")
    else:
        # dig exits 0 whatever the status: the script must read the line.
        dig.write_text(
            f"#!/bin/sh\necho ';; ->>HEADER<<- opcode: QUERY, status: {dig_status}, id: 1'\nexit 0\n"
        )
    dig.chmod(dig.stat().st_mode | stat.S_IXUSR)
    state = tmp_path / "state"
    state.mkdir(exist_ok=True)
    if ready:
        (state / ".ready").touch()
    env = {
        "PATH": f"{bindir}:/usr/bin:/bin",
        "AGENT_DRIVER": driver,
        "AGENT_STATE_DIR": str(state),
    }
    return subprocess.run(["/bin/sh", str(SCRIPT), mode], env=env, capture_output=True)


def _probe(*a: Any, **k: Any) -> int:
    return _probe_run(*a, **k).returncode


def test_probe_needs_the_marker(tmp_path: Path) -> None:
    for d in ("bind9", "powerdns", "technitium"):
        assert _probe(tmp_path, d, "NOERROR", ready=False) != 0


def test_bind9_probe_wants_noerror_not_dig_exit_code(tmp_path: Path) -> None:
    assert _probe(tmp_path, "bind9", "NOERROR") == 0
    # An operator RPZ entry rewriting the probe still proves the RPZ loaded.
    assert _probe(tmp_path, "bind9", "NXDOMAIN") == 0
    assert _probe(tmp_path, "bind9", "SERVFAIL") != 0
    assert _probe(tmp_path, "bind9", "REFUSED") != 0
    assert _probe(tmp_path, "bind9", None) != 0


def test_powerdns_probe_rejects_servfail_only(tmp_path: Path) -> None:
    assert _probe(tmp_path, "powerdns", "NOERROR") == 0
    assert _probe(tmp_path, "powerdns", "REFUSED") == 0
    assert _probe(tmp_path, "powerdns", "SERVFAIL") != 0


def test_technitium_probe_wants_any_reply(tmp_path: Path) -> None:
    assert _probe(tmp_path, "technitium", "NXDOMAIN") == 0
    assert _probe(tmp_path, "technitium", None) != 0


def test_ready_mode_is_lenient_startup_mode_is_strict(tmp_path: Path) -> None:
    """The readiness probe tolerates anything but SERVFAIL / REFUSED / silence;
    the startup probe holds BIND9 to NOERROR / NXDOMAIN."""
    for status in ("NOERROR", "NXDOMAIN"):
        assert _probe(tmp_path, "bind9", status, mode="ready") == 0
    for status in ("SERVFAIL", "REFUSED"):
        assert _probe(tmp_path, "bind9", status, mode="ready") != 0
    assert _probe(tmp_path, "bind9", None, mode="ready") != 0
    assert _probe(tmp_path / "unstamped", "bind9", "NOERROR", ready=False, mode="ready") != 0
    # Strict mode: BIND9 does not accept what ready mode shrugs at.
    assert _probe(tmp_path, "bind9", "FORMERR", mode="ready") == 0
    assert _probe(tmp_path, "bind9", "FORMERR", mode="startup") != 0


def test_technitium_ready_mode_accepts_refused(tmp_path: Path) -> None:
    """An authoritative-only Technitium (recursion off) REFUSEs a name it does
    not host. Startup already took that as an answer; readiness must too, or a
    pod that became Ready flips NotReady on its first readiness probe."""
    for status in ("NOERROR", "NXDOMAIN", "REFUSED", "SERVFAIL"):
        assert _probe(tmp_path, "technitium", status, mode="ready") == 0
        assert _probe(tmp_path, "technitium", status, mode="startup") == 0
    assert _probe(tmp_path, "technitium", None, mode="ready") != 0


def test_unknown_probe_mode_is_refused(tmp_path: Path) -> None:
    assert _probe(tmp_path, "bind9", "NOERROR", mode="bogus") == 2


# ── per-view health keys (#5596) ──────────────────────────────────────────


def _views_bundle(md: list[str] | None = None) -> dict:
    def view(name: str, clients: list[str], order: int) -> dict:
        v = {
            "id": name,
            "name": name,
            "match_clients": clients,
            "match_destinations": md or [],
            "recursion": True,
            "order": order,
            "transfer_key": {
                "name": f"spatium-view-{name}",
                "secret": "c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0MTIzNDU2Nzg=",
                "algorithm": "hmac-sha256",
            },
        }
        return v

    return {
        "options": {},
        # Neither view's match-clients admit loopback.
        "views": [view("a", ["10.0.0.0/8"], 0), view("b", ["192.168.0.0/16"], 1)],
        "zones": [_zone("example.com.", "a"), _zone("example.com.", "b")],
        "blocklists": [],
    }


def test_each_view_gets_its_own_health_key_first_and_refuses_the_others(
    tmp_path: Path,
) -> None:
    conf = _conf(tmp_path, _views_bundle())
    a = conf.split('view "a" {', 1)[1].split('view "b" {', 1)[0]
    b = conf.split('view "b" {', 1)[1]
    ma = re.search(r"match-clients \{ ([^\n]*) \};", a).group(1)  # type: ignore[union-attr]
    mb = re.search(r"match-clients \{ ([^\n]*) \};", b).group(1)  # type: ignore[union-attr]
    # Its own health key FIRST, the other refused, then the #920 items and
    # the operator's list.
    assert ma.startswith('key "spatium-health-1"; !key "spatium-health-2"; key "spatium-view-a"')
    assert ma.rstrip(";").endswith("10.0.0.0/8")
    assert mb.startswith('key "spatium-health-2"; !key "spatium-health-1"; key "spatium-view-b"')
    for n in (1, 2):
        assert f'include "{tmp_path / "health-keys" / f"{n}.key"}";' in conf
        kf = tmp_path / "health-keys" / f"{n}.key"
        assert f'key "spatium-health-{n}"' in kf.read_text()
        assert stat.S_IMODE(kf.stat().st_mode) == 0o600
    index = (tmp_path / "rendered.new" / "health-keys.index").read_text().split()
    assert index == [
        str(tmp_path / "health-keys" / "1.key"),
        str(tmp_path / "health-keys" / "2.key"),
    ]


def test_a_view_pinned_by_match_destinations_admits_its_health_key(
    tmp_path: Path,
) -> None:
    conf = _conf(tmp_path, _views_bundle(md=["192.0.2.1"]))
    a = conf.split('view "a" {', 1)[1].split('view "b" {', 1)[0]
    md = re.search(r"match-destinations \{ ([^\n]*) \};", a).group(1)  # type: ignore[union-attr]
    assert md.startswith('key "spatium-health-1"; key "spatium-view-a"')


def test_health_keys_are_stable_across_renders(tmp_path: Path) -> None:
    _conf(tmp_path, _views_bundle())
    first = (tmp_path / "health-keys" / "1.key").read_text()
    _conf(tmp_path, _views_bundle())
    assert (tmp_path / "health-keys" / "1.key").read_text() == first


def test_flat_config_has_no_health_keys(tmp_path: Path) -> None:
    conf = _conf(tmp_path, {"options": {}, "zones": [], "blocklists": []})
    assert "spatium-health-" not in conf
    assert not (tmp_path / "health-keys").exists()
    assert not (tmp_path / "rendered.new" / "health-keys.index").exists()


def test_bind9_wait_asks_every_view_with_its_key(tmp_path: Path, monkeypatch) -> None:
    _conf(tmp_path, _views_bundle())
    (tmp_path / "rendered").mkdir()
    (tmp_path / "rendered.new" / "health-keys.index").replace(
        tmp_path / "rendered" / "health-keys.index"
    )
    asked: list[str | None] = []
    servfail_view_2 = {"n": 2}

    class _Resp:
        def __init__(self, rc: int) -> None:
            self._rc = rc

        def rcode(self) -> int:
            return self._rc

    def udp(msg: Any, where: str, timeout: float = 0, **kw: Any) -> _Resp:
        name = str(msg.keyname) if msg.keyring else None
        asked.append(name)
        if name == "spatium-health-2.":
            servfail_view_2["n"] -= 1
            return _Resp(2 if servfail_view_2["n"] >= 0 else 0)
        return _Resp(0)

    monkeypatch.setattr(bind9.dns.query, "udp", udp)
    monkeypatch.setattr(bind9.time, "sleep", lambda s: None)
    monkeypatch.setattr(Bind9Driver, "daemon_running", lambda self: True)

    assert Bind9Driver(tmp_path).wait_until_serving(30.0) is True
    # View 1 passes once and is not asked again; view 2 is asked until it clears.
    assert asked.count("spatium-health-1.") == 1
    assert asked.count("spatium-health-2.") == 3


# ── probe script with per-view keys ───────────────────────────────────────


def _keyed_probe(tmp_path: Path, mode: str, statuses: dict[str, str]) -> tuple[int, list[str]]:
    """``statuses``: key file stem -> dig status. Returns (exit code, keys asked)."""
    state = tmp_path / "state"
    (state / "rendered").mkdir(parents=True)
    (state / ".ready").touch()
    keys = []
    for stem in statuses:
        kf = state / "health-keys" / f"{stem}.key"
        kf.parent.mkdir(exist_ok=True)
        kf.write_text(f"{stem}\n")
        keys.append(str(kf))
    (state / "rendered" / "health-keys.index").write_text("\n".join(keys) + "\n")
    bindir = tmp_path / "bin"
    bindir.mkdir()
    log = tmp_path / "asked"
    dig = bindir / "dig"
    dig.write_text(
        "#!/bin/sh\n"
        'k=""\n'
        'while [ $# -gt 0 ]; do [ "$1" = -k ] && k="$2"; shift; done\n'
        f'echo "$k" >> {log}\n'
        'st=$(cat "$k" 2>/dev/null | head -1)\n'
        'case "$st" in\n'
        + "".join(
            f'{stem}) echo ";; ->>HEADER<<- status: {s}, id: 1";;\n' for stem, s in statuses.items()
        )
        + "esac\nexit 0\n"
    )
    dig.chmod(0o755)
    env = {
        "PATH": f"{bindir}:/usr/bin:/bin",
        "AGENT_DRIVER": "bind9",
        "AGENT_STATE_DIR": str(state),
    }
    rc = subprocess.run(["/bin/sh", str(SCRIPT), mode], env=env, capture_output=True).returncode
    asked = [Path(k).stem for k in log.read_text().split()] if log.exists() else []
    return rc, asked


def test_startup_probe_checks_every_view_and_one_bad_view_fails_it(
    tmp_path: Path,
) -> None:
    rc, asked = _keyed_probe(
        tmp_path / "ok", "startup", {"1": "NOERROR", "2": "NXDOMAIN", "3": "NOERROR"}
    )
    assert rc == 0 and asked == ["1", "2", "3"]
    rc, asked = _keyed_probe(
        tmp_path / "bad", "startup", {"1": "NOERROR", "2": "SERVFAIL", "3": "NOERROR"}
    )
    assert rc != 0 and asked == ["1", "2"]  # stops at the first failing view


def test_ready_probe_asks_only_the_first_view_leniently(tmp_path: Path) -> None:
    rc, asked = _keyed_probe(tmp_path / "a", "ready", {"1": "NOERROR", "2": "SERVFAIL"})
    assert rc == 0 and asked == ["1"]
    rc, asked = _keyed_probe(tmp_path / "b", "ready", {"1": "SERVFAIL", "2": "NOERROR"})
    assert rc != 0 and asked == ["1"]


# ── every failure path says why (#5944) ───────────────────────────────────


def test_marker_missing_prints_its_path(tmp_path: Path) -> None:
    r = _probe_run(tmp_path, "bind9", "NOERROR", ready=False)
    assert r.returncode == 1
    assert r.stdout.decode().strip() == (
        f"not ready: {tmp_path / 'state'}/.ready missing (first apply not done)"
    )


def test_bad_status_and_no_reply_print_why(tmp_path: Path) -> None:
    for mode in ("startup", "ready"):
        r = _probe_run(tmp_path / mode / "a", "bind9", "SERVFAIL", mode=mode)
        assert r.returncode == 1
        assert r.stdout.decode().strip() == "not ready: bind9 query -> SERVFAIL"
        r = _probe_run(tmp_path / mode / "b", "bind9", None, mode=mode)
        assert r.returncode == 1
        assert r.stdout.decode().strip() == "not ready: no reply from 127.0.0.1:53"


def test_failing_view_is_named_by_key_file_not_contents(tmp_path: Path) -> None:
    state = tmp_path / "state"
    (state / "rendered").mkdir(parents=True)
    (state / ".ready").touch()
    kf = state / "view2.key"
    kf.write_text("TOPSECRETMATERIAL\n")
    (state / "rendered" / "health-keys.index").write_text(f"{kf}\n")
    bindir = tmp_path / "bin"
    bindir.mkdir()
    dig = bindir / "dig"
    dig.write_text("#!/bin/sh\necho ';; ->>HEADER<<- status: SERVFAIL, id: 1'\n")
    dig.chmod(0o755)
    env = {
        "PATH": f"{bindir}:/usr/bin:/bin",
        "AGENT_DRIVER": "bind9",
        "AGENT_STATE_DIR": str(state),
    }
    r = subprocess.run(["/bin/sh", str(SCRIPT), "startup"], env=env, capture_output=True)
    out = r.stdout.decode()
    assert r.returncode == 1
    assert out.strip() == "not ready: bind9 query -> SERVFAIL (view key view2.key)"
    assert "TOPSECRET" not in out
