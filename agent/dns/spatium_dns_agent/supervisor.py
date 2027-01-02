"""Supervisor — runs the DNS daemon + agent sync/heartbeat threads under tini.

If any child dies, signal everyone to stop and exit non-zero. The container
orchestrator (Docker / K8s) restarts us.
"""

from __future__ import annotations

import os
import sys
import threading
import time

import structlog

from . import one_at_a_time
from .admin_pusher import RndcStatusPoller
from .bootstrap import ensure_token
from .config import AgentConfig
from .dnssec_guard import DnssecGuard
from .drivers.base import DriverBase
from .drivers.bind9 import Bind9Driver, _in_view_map
from .drivers.powerdns import PowerDNSDriver
from .drivers.technitium import TechnitiumDriver
from .heartbeat import HeartbeatClient
from .ingest import IngestWorker, PowerDNSIngestWorker
from .metrics import MetricsPoller
from .oom_watch import STABLE_SECONDS, OomWatch, cgroup_memory_limit_bytes, is_oom_status
from .query_log_shipper import QueryLogShipper
from .spool import SpoolManager
from .stop_signal import StopSignal
from .sync import SyncLoop, clear_ready_marker
from .telemetry import TelemetryWatcher
from .telemetry import read as read_telemetry

log = structlog.get_logger(__name__)

#: What the heartbeat's ``daemon`` field carries while the daemon start is
#: deferred (no bundle rendered yet, #1056). ``sync.py`` sets its own
#: degraded verdicts on a failed apply and clears them after the next good
#: poll; this one is set when the wait begins and cleared by the supervisor
#: the moment the daemon is up — and only if it is still the supervisor's
#: own, so a sync verdict set meanwhile is left alone.
DEFERRED_DAEMON_STATUS: dict[str, str] = {
    "status": "degraded",
    "reason": "start deferred, no bundle yet",
}


def wait_log_due(ticks_waiting: int) -> bool:
    """Whether the waiting state is logged on this tick (1 s each): the first
    tick, then doubling to 32 s, then every minute. With the crash loop gone
    this line is nearly the only signal a stuck agent produces, so it has to
    be in a ``kubectl logs --tail`` an hour in — without a line a second."""
    return ticks_waiting in (1, 2, 4, 8, 16, 32) or (
        ticks_waiting >= 60 and ticks_waiting % 60 == 0
    )


#: #1077 — the control plane keeps query logs 24 h (``prune_logs.py``); a
#: spooled batch older than that would be pruned on arrival.
DEFAULT_LOG_MAX_AGE_HOURS = 24.0


def _log_max_age_seconds() -> float | None:
    """``AGENT_SPOOL_LOG_MAX_AGE_HOURS`` as seconds; ``0`` disables expiry."""
    raw = os.environ.get("AGENT_SPOOL_LOG_MAX_AGE_HOURS", "")
    try:
        hours = float(raw) if raw.strip() else DEFAULT_LOG_MAX_AGE_HOURS
    except ValueError:
        log.warning("agent_spool_log_max_age_invalid", value=raw)
        hours = DEFAULT_LOG_MAX_AGE_HOURS
    return hours * 3600 if hours > 0 else None


def build_spool_manager(cfg: AgentConfig) -> SpoolManager:
    """The DNS agent's durable push spool (#1077): one share of
    ``AGENT_SPOOL_MAX_BYTES`` per stream. Query logs dominate by volume;
    metrics are one small row a minute, so weeks fit in their share."""
    manager = SpoolManager(cfg.state_dir)
    manager.declare("query_log", 0.85, max_age_seconds=_log_max_age_seconds())
    manager.declare("metrics", 0.15)
    return manager


def _clear_deferred_status(heartbeat, oom: OomWatch | None = None) -> None:
    if heartbeat.daemon_status.get("reason") == DEFERRED_DAEMON_STATUS["reason"]:
        # An OOM record (#1725) outlives the deferral: the daemon being
        # launched is not the daemon surviving its config.
        oom_status = oom.daemon_status() if oom is not None else None
        heartbeat.daemon_status = oom_status or {"status": "ok"}


#: The process each daemon-managing driver supervises, for the OOM reason.
_DAEMON_NAMES = {"bind9": "named", "powerdns": "pdns_server", "technitium": "Technitium"}


def _select_driver(cfg: AgentConfig) -> DriverBase:
    if cfg.driver == "bind9":
        return Bind9Driver(state_dir=cfg.state_dir)
    if cfg.driver == "powerdns":
        return PowerDNSDriver(state_dir=cfg.state_dir)
    if cfg.driver == "technitium":
        return TechnitiumDriver(state_dir=cfg.state_dir)
    raise RuntimeError(f"Unknown driver: {cfg.driver}")


#: How long, after a stop request, the exit waits for the sync thread to
#: finish whatever apply it is in the middle of (a render, the directory swap,
#: the fallback cache write). A thread parked in the control-plane long-poll
#: does not count: it holds nothing and is simply left behind. Well inside the
#: charts' 60 s grace period even after the preStop sleep.
QUIESCE_SECONDS = 20.0

#: #7429 — how long, at most, the exit waits for the goodbye to the control
#: plane, counted from the stop request (so an apply waited for above uses it
#: up). Only a control plane that does not answer costs any of it.
GOODBYE_WAIT_SECONDS = 2.0


def _idle_wait(stopping: StopSignal, seconds: float) -> bool:
    """The main loop's tick: sleeps ``seconds``, or returns at once when a stop
    was requested (the signal handler only leaves a note, it never raises)."""
    return stopping.wait(seconds)


def run(cfg: AgentConfig) -> int:
    # Every start, so it cannot scroll out of view (#1220).
    tls_warning = cfg.tls_warning()
    if tls_warning:
        log.warning("control_plane_tls", detail=tls_warning)

    # #5596 — readiness is this boot's claim: drop the previous run's marker
    # before anything can start the daemon (a hostPath state dir keeps it).
    clear_ready_marker(cfg.state_dir)

    # #6563 — on a node that was cut off, the pod this one replaces may still run.
    # Not Ready while it waits: a startup probe the old daemon passes for it would
    # leave this boot's long zone load to the liveness probe. Hence the marker is
    # gone before the wait, and again after it (the old agent may have set it).
    if one_at_a_time.hold(cfg.state_dir):
        clear_ready_marker(cfg.state_dir)

    # Bootstrap / token
    _agent_id, token = ensure_token(cfg)
    token_ref = [token]

    driver = _select_driver(cfg)
    spools = build_spool_manager(cfg)
    heartbeat = HeartbeatClient(cfg, token_ref, driver=driver, spool_manager=spools)
    # #4139 — name this process to the control plane BEFORE the sync loop's
    # boot apply below, so the server stops reading the previous process's
    # ``ok`` at once rather than at the first poll after the apply.
    heartbeat.announce()
    # #1725 — the OOM-kill baseline is read before anything can start the
    # daemon (the sync loop's cache bootstrap below may), so a kill during
    # that first apply still counts.
    oom = OomWatch(
        cfg.state_dir,
        daemon=_DAEMON_NAMES.get(cfg.driver, cfg.driver),
        limit_bytes=cgroup_memory_limit_bytes(),
    )
    syncer = SyncLoop(cfg, token_ref, driver, heartbeat, oom_watch=oom)
    # The daemon was killed by the container's memory limit on an earlier
    # run: say so from the first heartbeat on, so a crash loop does not read
    # ``ok`` between restarts. A verdict the sync bootstrap set stands.
    oom_status = oom.daemon_status()
    if oom_status is not None and not heartbeat.daemon_status:
        heartbeat.daemon_status = oom_status

    # Spawn daemon before threads so the first poll can reload it if needed
    driver.start_daemon()

    threads = [
        threading.Thread(target=syncer.run, name="sync", daemon=True),
        threading.Thread(target=heartbeat.run, name="heartbeat", daemon=True),
    ]

    # BIND9-specific telemetry / admin threads (statistics-channels
    # XML, rndc status). PowerDNS exposes its own surfaces via the
    # REST API instead, so we skip those threads on a PowerDNS
    # daemon to avoid spurious errors. The query-log shipper is
    # driver-agnostic — both BIND9 and PowerDNS write a log file
    # (BIND via ``query_log_file`` directive, PowerDNS via the
    # agent's stderr-to-file capture in ``start_daemon``); the
    # control plane dispatches parsing by ``server.driver`` so the
    # ingest endpoint accepts either format.
    metrics: MetricsPoller | None = None
    query_log: QueryLogShipper | None = None
    rndc_status: RndcStatusPoller | None = None
    ingest: IngestWorker | None = None
    telemetry_watcher: TelemetryWatcher | None = None
    dnssec_guard: DnssecGuard | None = None
    if cfg.driver == "bind9":
        tree = cfg.state_dir / Bind9Driver.rendered_dir_name
        # #5974 — follows the live tree: the dnstap reader runs only while the
        # group has dnstap on.
        telemetry_watcher = TelemetryWatcher(tree)
        threads.append(
            threading.Thread(
                target=telemetry_watcher.run, name="telemetry", daemon=True
            )
        )
        metrics = MetricsPoller(
            cfg,
            token_ref,
            spool=spools.get("metrics"),
            zones_selected=lambda: bool(
                read_telemetry(tree).get("zone_statistics")
            ),
            shared_zones=lambda: {
                (view, zone) for zone, view in _in_view_map(tree)
            },
        )
        query_log = QueryLogShipper(cfg, token_ref, spool=spools.get("query_log"))
        rndc_status = RndcStatusPoller(cfg, token_ref)
        # Ingest-back for externally-injected DDNS records (issue #641).
        # AXFRs dynamic zones from loopback and ships unknown records to
        # the control plane. (PowerDNS runs its own variant, #1524.)
        ingest = IngestWorker(cfg, token_ref)
        # #6011 — watches that signed zones are served signed.
        dnssec_guard = DnssecGuard(
            driver,
            lambda: syncer.applied_zones(),
            rerender=lambda: syncer.request_rerender(),
            resign=lambda zones: syncer.request_resign(zones),
        )
        syncer.dnssec_guard = dnssec_guard
        threads.extend(
            [
                threading.Thread(target=metrics.run, name="metrics", daemon=True),
                threading.Thread(target=query_log.run, name="query-log", daemon=True),
                threading.Thread(
                    target=rndc_status.run, name="rndc-status", daemon=True
                ),
                threading.Thread(target=ingest.run, name="ingest", daemon=True),
                threading.Thread(target=dnssec_guard.run, name="dnssec-guard", daemon=True),
            ]
        )
    elif cfg.driver == "powerdns":
        # PowerDNS log file is created by ``start_daemon`` redirecting
        # ``pdns_server`` stderr into the agent's own state dir
        # (so the unprivileged ``spatium`` user can write it).
        # Override via ``DNS_QUERY_LOG_PATH`` env var in custom deploys.
        pdns_log_path = str(cfg.state_dir / "pdns.log")
        query_log = QueryLogShipper(
            cfg, token_ref, path=pdns_log_path, spool=spools.get("query_log")
        )
        # Ingest-back for externally-injected DDNS records (issues #641 /
        # #1524) — reads dynamic zones back over the loopback REST API
        # and ships unknown records to the control plane, closing the
        # loop the BIND9 worker already closed via AXFR.
        ingest = PowerDNSIngestWorker(cfg, token_ref)
        threads.append(
            threading.Thread(target=query_log.run, name="query-log", daemon=True),
        )
        threads.append(
            threading.Thread(target=ingest.run, name="ingest", daemon=True),
        )
    # technitium: no query-log thread in v1 — Technitium's query logging is
    # API/DB-backed (``/api/logs/query*``), not a tailable text file like
    # BIND9's query_log_file or PowerDNS's redirected stderr capture. Wiring
    # it needs a poll-and-diff shipper, not the existing file-tailing
    # QueryLogShipper — deferred to a fast-follow phase.

    for t in threads:
        t.start()

    # #6687: the handler only leaves a note. Everything a stop needs is done
    # below, once the loop has seen it.
    stopping = StopSignal()
    stopping.install()

    # Every supported driver in this image manages its own daemon
    # process (BIND9, PowerDNS, Technitium). If the daemon dies, we exit
    # non-zero so the orchestrator restarts the container — agent + daemon
    # are bound lifecycle-wise.
    #
    # "Dies" presumes it was launched. ``start_daemon()`` above returns
    # WITHOUT a daemon when no config has been rendered yet (BIND9
    # ``named_conf_missing_startup_deferred``, PowerDNS
    # ``pdns_conf_missing_startup_deferred``) and the sync loop launches it
    # from ``swap_and_reload`` once the first bundle lands. The first bind
    # pod on a freshly joined cluster member always boots that way — its
    # state dir is empty and the control plane has not built its bundle
    # yet — and reading that deferred start as a death made this loop
    # return 2 one tick after boot: kubelet then back-off-restarted the
    # container until the bundle happened to arrive inside the 1 s window
    # (#1056: ``dns_daemon_exited`` 1.0 s after the deferral, Last State
    # exit 2, restart count +2 on a member). So: wait while nothing has
    # been launched, exit only when a launched daemon is gone. The charts'
    # liveness probes (tcp :53 — the appliance chart's, and the umbrella
    # chart's since #1056) still bound the wait if no bundle ever comes.
    daemon_managed_drivers = {"bind9", "powerdns", "technitium"}
    # The deferred wait can only ever begin here — ``daemon_launched()`` goes
    # back to False only inside a driver's own restart, which the loop skips
    # (#1402) — so it is measured from the loop's start (a breath
    # after ``start_daemon`` deferred), not from the tick that first noticed
    # it: the re-log then reads 1, 2, 4, 8 … s, the schedule's own numbers.
    loop_started = time.monotonic()
    up_since: float | None = None
    waiting = False
    waiting_ticks = 0
    while not stopping.is_set():
        _idle_wait(stopping, 1.0)
        # A stop requested during the tick (SIGTERM / SIGINT: a DaemonSet
        # rollout, a scale-down, an operator) may have taken the daemon with
        # it. Whatever the checks below would find dead now died because we
        # were told to stop — take the designed exit, not the crash exits,
        # so the container's last state reads 0 rather than "daemon exited"
        # (#1056: every rollout ended the old container with exit 2).
        if stopping.is_set():
            break
        # #5596 — an applied boot whose serving check timed out keeps trying
        # here, so a control plane that is down (no further apply to retry on)
        # does not leave a pod that serves from its cache NotReady for ever.
        syncer.retry_ready_marker()
        # #1402 — no verdict while the driver restarts its own daemon (PowerDNS
        # re-reading a changed pdns.conf): mid-restart the old daemon is gone
        # while ``daemon_pid`` still names it, then ``daemon_pid`` is cleared
        # before the new spawn, and those read as a death and as a deferred
        # start. The restart is bounded (stop timeout, spawn wait, API wait),
        # and a daemon it fails to bring up is judged on the next tick.
        if cfg.driver in daemon_managed_drivers and not driver.daemon_restarting():
            if driver.daemon_running():
                if waiting:
                    log.info(
                        "dns_daemon_launched_after_deferred_start",
                        driver=cfg.driver,
                        waited_s=round(time.monotonic() - loop_started, 1),
                    )
                    waiting = False
                    waiting_ticks = 0
                    _clear_deferred_status(heartbeat, oom)
                # #1725 — the OOM record clears only once the daemon has stayed
                # up longer than a crash loop's back-off.
                if up_since is None:
                    up_since = time.monotonic()
                elif oom.record and time.monotonic() - up_since >= STABLE_SECONDS:
                    log.info("dns_daemon_oom_record_cleared", stable_s=STABLE_SECONDS)
                    oom.clear()
                    if is_oom_status(heartbeat.daemon_status):
                        heartbeat.daemon_status = {"status": "ok"}
                # #1067 — a daemon that is up, and about which nothing else has
                # been said, is ``ok``. Until now a normal boot (rendered config
                # present, ``named`` started at once) left ``daemon_status`` as
                # the empty dict for the life of the process, so the heartbeat
                # carried ``daemon: {}`` and the control plane, which now keeps
                # the state, could only read UNKNOWN for a healthy server. Only
                # the empty dict is filled: a verdict the sync loop set
                # (``degraded`` on a failed apply) is its to clear.
                if not heartbeat.daemon_status:
                    heartbeat.daemon_status = {"status": "ok"}
            elif driver.daemon_launched():
                # The stop check above closes the 1 s sleep, not the checks
                # themselves: the handler runs between bytecodes, so a SIGTERM
                # that lands inside ``daemon_running()`` (a rollout that took
                # named first) arrives here with the daemon gone and the stop
                # already requested. A stop is a stop, whenever it lands.
                # The restart check above ran before these reads, so a restart
                # can have begun since (the old pid is what died) or finished
                # since (a new daemon is up). Ask again before calling it a
                # death.
                if not stopping.is_set() and not (
                    driver.daemon_restarting() or driver.daemon_running()
                ):
                    log.error("dns_daemon_exited", driver=cfg.driver)
                    # #2019 — the agent outlived the daemon: a watched death,
                    # the evidence a bundle needs before it is quarantined
                    # (an unexplained end of the whole process is not).
                    # #3552 — and whether the OOM killer did it, so the
                    # restarted agent names it on the apply verdict too (the
                    # cgroup counter does not survive the container restart).
                    oom_killed = oom.fired()
                    syncer.note_daemon_death(oom_killed=oom_killed)
                    if oom_killed:
                        # Persisted before the exit, so the restarted agent
                        # reports it (#1725).
                        oom.note_daemon_killed()
                    return 2
            elif driver.daemon_restarting():
                pass  # ``daemon_pid`` cleared mid-restart: not a deferred start
            else:
                if not waiting:
                    waiting = True
                    # #2019 — a start the sync loop deferred on purpose (the
                    # cached bundle held back after the daemon died on it)
                    # already carries the reason; "no bundle yet" would hide it.
                    reason = str(heartbeat.daemon_status.get("reason") or "")
                    if not reason.startswith("config_apply_"):
                        heartbeat.daemon_status = dict(DEFERRED_DAEMON_STATUS)
                waiting_ticks += 1
                if wait_log_due(waiting_ticks):
                    log.info(
                        "dns_daemon_start_deferred_waiting",
                        driver=cfg.driver,
                        waited_s=round(time.monotonic() - loop_started, 1),
                        note="start_daemon spawned nothing (no rendered config yet); "
                        "the sync loop launches the daemon after the first bundle",
                    )
        # If any critical thread died, exit so the container orchestrator
        # restarts us. A 401/404 is not a death: the sync and heartbeat
        # threads re-register in process (#2052), so the daemon serving from
        # cache is never taken down for one.
        dead = [t.name for t in threads if not t.is_alive()]
        if dead and not stopping.is_set():
            log.error("dns_agent_thread_died", threads=dead)
            # #2019 — the agent chose this exit; whatever bundle is still
            # settling did not kill the daemon, so it is not counted as a death.
            syncer.note_orderly_exit()
            return 2

    log.info("dns_agent_signal_received")
    heartbeat.stop()
    # #7429 — beside the stop below, on its own thread. The DNS daemon is not
    # signalled here (#5596), and answers until the container ends.
    goodbye = threading.Thread(target=heartbeat.goodbye, name="goodbye", daemon=True)
    goodbye_until = time.monotonic() + GOODBYE_WAIT_SECONDS
    goodbye.start()
    syncer.stop()
    if metrics is not None:
        metrics.stop()
    if query_log is not None:
        query_log.stop()
    if rndc_status is not None:
        rndc_status.stop()
    if telemetry_watcher is not None:
        telemetry_watcher.stop()
    if ingest is not None:
        ingest.stop()
    if dnssec_guard is not None:
        dnssec_guard.stop()
    syncer.note_orderly_exit()
    # #5596 — a requested stop does NOT stop the daemon. named / pdns / dotnet
    # stop answering within ~0.3 s of a stop request, but the pod stays the
    # Service endpoint (and MetalLB keeps the address) until the CONTAINER
    # exits, 1.5-3 s later: every restart then lost queries in that gap. So
    # the agent exits promptly and the daemon keeps answering until the
    # container is torn down. tini (no -g) signals only its child, the agent
    # (the entrypoint execs it); the daemon is the agent's child and is never
    # signalled. Its state is safe: zones are re-rendered from the bundle and
    # DDNS journals survive a kill. ``stop_daemon`` stays on the drivers for
    # any other caller.
    #
    # The one thing the exit does wait for: an apply already in progress on the
    # sync thread (it is a daemon thread, killed with the process), so a render,
    # the directory swap or the fallback cache write (#882, non-negotiable #5)
    # is never cut in half. A long-poll in flight is not waited for.
    syncer.wait_quiescent(threads[0], QUIESCE_SECONDS)
    goodbye.join(timeout=max(0.0, goodbye_until - time.monotonic()))
    log.info("dns_agent_exiting")
    return 0


def main_entry() -> int:
    cfg = AgentConfig.from_env()
    cfg.state_dir.mkdir(parents=True, exist_ok=True)
    return run(cfg)


if __name__ == "__main__":
    sys.exit(main_entry())
