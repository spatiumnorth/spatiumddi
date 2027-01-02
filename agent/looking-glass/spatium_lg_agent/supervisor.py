"""Supervisor — starts gobgpd, then runs sync + RIB-poll + heartbeat + BMP threads.

Mirrors the DNS agent's ``supervisor.py``: the Python agent process owns
the daemon subprocess directly (``gobgp.start_daemon`` — there is exactly
one daemon to manage here, same as BIND9's single ``named``), rather than
a shell-level supervise loop. If gobgpd dies, or any agent thread dies
(a 401/404 no longer ends one: it re-registers in process, #2052 — see
``bootstrap.reauthenticate``), the process exits non-zero so the container
orchestrator restarts everything, which re-launches gobgpd from the
last-known-good on-disk config (non-negotiable #5).
"""

from __future__ import annotations

import subprocess
import sys
import threading
from contextlib import suppress

import structlog

from . import gobgp
from .bmp.station import BMPStation
from .bootstrap import ensure_token
from .config import AgentConfig
from .heartbeat import HeartbeatClient
from .rib import RibPoller
from .stop_signal import StopSignal
from .sync import SyncLoop

log = structlog.get_logger(__name__)


def run(cfg: AgentConfig) -> int:
    # Every start, so it cannot scroll out of view (#1220).
    tls_warning = cfg.tls_warning()
    if tls_warning:
        log.warning("control_plane_tls", detail=tls_warning)

    _agent_id, token = ensure_token(cfg)
    token_ref = [token]

    proc = gobgp.start_daemon(cfg)

    # Wait for gobgpd's gRPC to answer before the sync thread fires its first
    # apply_config() (→ reload() → SIGHUP). A SIGHUP that lands during gobgpd's
    # startup window — before it installs its SIGHUP handler — hits the default
    # disposition (terminate) and kills the daemon, which then surfaces ~1s
    # later as a bogus lg_gobgpd_exited crashloop (issue #576).
    ready = gobgp.wait_until_ready(cfg, proc)
    if not ready and not gobgp.daemon_running(proc):
        # gobgpd exited during startup — a genuine config/bind failure, already
        # logged by wait_until_ready. Don't start the worker threads against a
        # dead daemon (avoidable secondary error logs) or wait a full poll tick
        # to notice: exit now so the container restarts + re-bootstraps from the
        # cached PSK (non-negotiable #5). A False return with gobgpd still alive
        # means it was merely slow to answer gRPC within the timeout — proceed,
        # since --config-auto-reload delivers the config via gobgpd's own file
        # watch and the 1s daemon_running poll below still guards it.
        log.error("lg_gobgpd_exited")
        return 2

    heartbeat = HeartbeatClient(cfg, token_ref)
    rib = RibPoller(cfg, token_ref, heartbeat)
    # #4625 — listens only while the bundle names a BMP router. Built before
    # the sync loop, whose cached-bundle preload hands it the allow list.
    bmp = BMPStation(cfg, token_ref)
    syncer = SyncLoop(cfg, token_ref, heartbeat, rib, proc, bmp=bmp)

    threads = [
        threading.Thread(target=syncer.run, name="sync", daemon=True),
        threading.Thread(target=rib.run, name="rib-poll", daemon=True),
        threading.Thread(target=heartbeat.run, name="heartbeat", daemon=True),
        threading.Thread(target=bmp.run, name="bmp", daemon=True),
    ]
    for t in threads:
        t.start()

    # #6687: the handler only leaves a note. Everything a stop needs is done
    # below, once the loop has seen it.
    stopping = StopSignal()
    stopping.install()

    while not stopping.wait(1.0):
        if not gobgp.daemon_running(proc):
            log.error("lg_gobgpd_exited")
            return 2
        # If any agent thread died, exit so the container orchestrator
        # restarts us. A 401/404 is not a death: the thread re-registers in
        # process (#2052), so the daemon is never taken down for one.
        dead = [t.name for t in threads if not t.is_alive()]
        if dead:
            log.error("lg_agent_thread_died", threads=dead)
            return 2

    log.info("lg_agent_signal_received")
    heartbeat.stop()
    syncer.stop()
    rib.stop()
    bmp.stop()
    if gobgp.daemon_running(proc):
        proc.terminate()
        # The container ends with this process, and gobgpd with it: give it the
        # moment it needs to close its sessions.
        with suppress(subprocess.TimeoutExpired):
            proc.wait(timeout=1.0)

    log.info("lg_agent_exiting")
    return 0


def main_entry() -> int:
    cfg = AgentConfig.from_env()
    cfg.state_dir.mkdir(parents=True, exist_ok=True)
    return run(cfg)


if __name__ == "__main__":
    sys.exit(main_entry())
