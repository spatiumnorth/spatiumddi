"""Heartbeat loop — liveness + daemon status + token rotation."""

from __future__ import annotations

import json
import os
import random
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
import structlog

from . import __version__, kea_ctrl
from .bootstrap import reauthenticate
from .cache import save_token
from .config import AgentConfig
from .config_apply import ApplyStatus
from .ha_tls import current_capabilities
from .instance import AGENT_INSTANCE, AGENT_INSTANCE_HEADER
from .key_id import AGENT_KEY_ID_HEADER, key_id
from .kea_down import KeaDownWatch
from .lease_repair import REPORT_DIR
from .memory_stats import memory_report
from .oom_watch import OomWatch, read_kea_pids
from .spool import SpoolManager

log = structlog.get_logger(__name__)

# How long a control plane that refused ``capabilities`` (it predates the
# field) is left alone before the field is offered again.
CAPABILITIES_RETRY_SECONDS = 600.0
# The most lease-file repair reports one heartbeat carries (#6295); the control
# plane's model takes no more.
LEASE_REPAIRS_PER_BEAT = 20


class HeartbeatClient:
    def __init__(
        self,
        cfg: AgentConfig,
        token_ref: list[str],
        spool_manager: SpoolManager | None = None,
    ):
        self.cfg = cfg
        self.token_ref = token_ref
        self._stop = threading.Event()
        self.daemon_status: dict[str, Any] = {}
        # #2023 — the supervisor sets this. A standing OOM record outranks
        # ``daemon_status`` on the wire (see ``_wire_daemon``).
        self.oom_watch: OomWatch | None = None
        # #6295 — a Kea daemon the entrypoint keeps restarting.
        self.kea_down = KeaDownWatch(
            cfg.state_dir,
            {4: cfg.kea_control_socket, 6: cfg.kea_control_socket_v6},
        )
        # #6295 — reports of repaired lease files are files in the state dir,
        # removed once a heartbeat carrying them is answered 200. A control
        # plane that refuses the field is offered it again later: the report
        # waits for the upgrade instead of being lost.
        self._lease_repairs_retry_at = 0.0
        self._reported_down = False
        # #882 — set by SyncLoop (constructed after this object, assigns itself
        # in). Rides the heartbeat's ``config`` field so the control plane can
        # tell a Kea that is up but running a REVERTED config apart from one
        # that converged. Defaults to a healthy ApplyStatus so a heartbeat sent
        # before the first sync doesn't report a failure that hasn't happened.
        self.config_apply: ApplyStatus = ApplyStatus()
        self.lease_count_since_start = 0
        self.pending_acks: list[dict] = []
        # #637 — cached Kea daemon version. See _kea_version(); immutable for the
        # life of this process, so it is probed until it answers and then reused.
        self._kea_version_cached: str | None = None
        # #1077 — the durable push spool; its status() rides the heartbeat's
        # ``spool`` field so the control plane can show a backlog replaying
        # (and alert on trims) instead of a silent hole that fills in later.
        self.spool_manager = spool_manager
        # Set when the control plane 422s the ``spool`` field: its heartbeat
        # model is ``extra="forbid"`` and predates #1077. Dropping the field
        # keeps the agent's liveness signal alive across the version skew.
        self._spool_field_unsupported = False
        # #4193 — same skew handling for the ``memory`` block (container
        # usage + RSS); dropped for the life of the process once refused.
        self._memory_block_unsupported = False
        # #3782 — what the spool cannot count: events read from Kea but not
        # yet delivered or spooled. Set by the supervisor to the lease
        # watcher's ``pending_status``; merged into the ``lease_events``
        # stream and the rollup below. Extra keys are ignored by a control
        # plane that predates them.
        self.pending_provider: Callable[[], dict[str, Any]] | None = None
        # Same skew handling for ``capabilities``, with one difference: it is
        # what opens the HA peer-credential gate, so the field is offered
        # again every CAPABILITIES_RETRY_SECONDS rather than dropped for the
        # life of the process. During a rolling upgrade this agent can come up
        # while an older api pod still answers, and the control plane is then
        # upgraded under it without the agent re-registering — a latched drop
        # would keep the gate shut until something restarted the agent.
        self._capabilities_retry_at = 0.0
        # #3790 — Kea subnet ids the daemon runs, set by SyncLoop after each
        # apply. None until the first one. The partner's bundle carries them
        # (the HA ordering rule). Dropped for good when the control plane 422s
        # the field (it predates #3790; capabilities, which gate use of it,
        # are then not honoured either).
        self.applied_subnet_ids: list[int] | None = None
        self._applied_field_unsupported = False
        # #5704 — the supervisor sets this to the DISCOVER watch's ``state``
        # (running | off | failed). Dropped for good when the control plane
        # 422s the field (it predates #5704).
        self.discover_watch_state: Callable[[], str] | None = None
        self._discover_watch_unsupported = False

    def stop(self) -> None:
        self._stop.set()

    def _client(self, timeout: float = 15.0) -> httpx.Client:
        return httpx.Client(
            base_url=self.cfg.control_plane_url,
            verify=self.cfg.httpx_verify(),
            timeout=timeout,
        )

    def _kea_version(self) -> str | None:
        """Running Kea daemon version, probed once and cached.

        The Kea binary cannot change while this process lives — a new image means
        a new container, which restarts the agent too. So probe until we get an
        answer, then stop: re-opening the control socket on every heartbeat would
        be a blocking round-trip (``send_command`` waits up to 10s) on the very
        thread that carries our liveness signal, and a wedged Kea would stall the
        heartbeat rather than merely failing to report a version.

        Stays None-and-retrying until the daemon first answers, which covers the
        cold-start window where the agent is up before Kea's socket is.
        """
        if self._kea_version_cached is None:
            self._kea_version_cached = kea_ctrl.version_get(self.cfg.kea_control_socket)
        return self._kea_version_cached

    def _wire_daemon(self) -> dict[str, Any]:
        """The ``daemon`` field to send: an OOM record (#2023) or a crash loop
        (#6295) when one stands, else the sync loop's own status.

        An overlay rather than a ``daemon_status`` assignment because the sync
        loop writes ``{"status": "ok"}`` after every good reload, and a Kea
        that was just killed reloads fine: an assignment would be erased on the
        next apply, and an apply succeeding says nothing about whether Kea then
        survives its config."""
        oom = self.oom_watch.daemon_status() if self.oom_watch is not None else None
        if oom is not None:
            return oom
        down = self.kea_down.daemon_status()
        if down is not None:
            self._reported_down = True
            return down
        if self._reported_down and not self.daemon_status:
            # The sync loop has nothing to say (nothing to apply), and the
            # control plane keeps the last word it got: take it back.
            return {"status": "ok"}
        return self.daemon_status

    def _pending_lease_repairs(self) -> tuple[list[dict[str, Any]], list[Path]]:
        reports: list[dict[str, Any]] = []
        paths: list[Path] = []
        directory = self.cfg.state_dir / REPORT_DIR
        for path in sorted(directory.glob("*.json"))[:LEASE_REPAIRS_PER_BEAT]:
            try:
                report = json.loads(path.read_text())
            except (OSError, ValueError) as exc:
                log.warning("heartbeat_lease_repair_unreadable", error=str(exc))
                path.unlink(missing_ok=True)
                continue
            if isinstance(report, dict):
                reports.append(report)
                paths.append(path)
        return reports, paths

    def announce(self) -> None:
        """Name this process to the control plane before the boot apply (#4139).

        The first heartbeat of a new process, sent before the sync loop's
        bootstrap apply. Its ``X-Spatium-Agent-Instance`` makes the control
        plane take the server over from the previous process and retire that
        process's stale ``ok`` now, instead of at the first config poll, which
        comes only after the boot apply. Best effort and short: with the
        control plane down the agent boots from its cache at once
        (non-negotiable #5), and a control plane that predates this simply
        records an ordinary heartbeat.
        """
        try:
            self.send_once(announce=True)
        except Exception as exc:  # noqa: BLE001 — never costs the boot
            log.warning("dhcp_agent_announce_failed", error=str(exc))

    def _spool_with_pending(self, spool: dict[str, Any]) -> dict[str, Any]:
        """Fold the in-memory lease backlog (#3782) into the spool report."""
        if self.pending_provider is None:
            return spool
        try:
            pending = self.pending_provider()
        except Exception as exc:  # noqa: BLE001 — telemetry must never cost liveness
            log.warning("heartbeat_pending_status_failed", error=str(exc))
            return spool
        streams = spool.get("streams")
        if isinstance(streams, dict) and isinstance(streams.get("lease_events"), dict):
            streams["lease_events"].update(pending)
        spool.update(pending)
        return spool

    def send_once(self, *, announce: bool = False) -> None:
        # Drain queued op acks (queued by SyncLoop when bundle includes pending_ops).
        ops_ack: list[dict] = []
        while self.pending_acks:
            ops_ack.append(self.pending_acks.pop(0))
        daemon = self._wire_daemon()
        body: dict[str, Any] = {
            "agent_version": __version__,
            "pid": os.getpid(),
            "status": daemon.get("status", "ok"),
            "daemon": daemon,
            # #882 — last config-apply verdict. The server's request model has
            # declared a ``config`` field since the beginning; until now the
            # DHCP agent never sent one and the handler never read one.
            "config": self.config_apply.as_dict(),
            "lease_count_since_start": self.lease_count_since_start,
            "ops_ack": ops_ack,
            # #637 — the running Kea daemon's version (e.g. "3.0.3"), read live
            # off the control socket. The rolling-upgrade preflight needs it:
            # Kea 3.0's HA hook cannot talk to a peer older than 2.7, so a
            # node-at-a-time upgrade across that boundary breaks HA mid-run.
            # None = daemon not up yet / didn't answer; the control plane must
            # treat that as "unknown", never as "old".
            "kea_version": None if announce else self._kea_version(),
        }
        if time.monotonic() >= self._capabilities_retry_at:
            body["capabilities"] = current_capabilities()
        repair_paths: list[Path] = []
        if time.monotonic() >= self._lease_repairs_retry_at:
            repairs, repair_paths = self._pending_lease_repairs()
            if repairs:
                body["lease_repairs"] = repairs
        if self.applied_subnet_ids is not None and not self._applied_field_unsupported:
            body["applied_subnet_ids"] = list(self.applied_subnet_ids)
        if (
            self.discover_watch_state is not None
            and not self._discover_watch_unsupported
        ):
            try:
                body["discover_watch"] = self.discover_watch_state()
            except (
                Exception
            ) as exc:  # noqa: BLE001 — telemetry must never cost liveness
                log.warning("heartbeat_discover_watch_state_failed", error=str(exc))
        if self.spool_manager is not None and not self._spool_field_unsupported:
            try:
                body["spool"] = self._spool_with_pending(self.spool_manager.status())
            except (
                Exception
            ) as exc:  # noqa: BLE001 — telemetry must never cost liveness
                log.warning("heartbeat_spool_status_failed", error=str(exc))
        # #4193 — what the container, Kea and this agent actually use. Best
        # effort: an unreadable field is left out, and with nothing readable
        # the block is not sent at all.
        if not self._memory_block_unsupported:
            mem = memory_report(read_kea_pids())
            if mem is not None:
                body["memory"] = mem
        # #170 Wave C1 — slot / deployment / upgrade-state telemetry
        # used to ship here per Phase 8f-2; now lives on the
        # supervisor's heartbeat (one producer instead of three).
        # The DHCP service container drops the host bind mounts in C1
        # so it can no longer read those signals anyway.
        sent_token = self.token_ref[0]
        try:
            with self._client(timeout=3.0) if announce else self._client() as c:
                resp = c.post(
                    "/api/v1/dhcp/agents/heartbeat",
                    json=body,
                    headers=self._auth_headers(),
                )
                if (
                    resp.status_code == 422
                    and "capabilities" in body
                    and "capabilities" in resp.text
                ):
                    log.warning("heartbeat_capabilities_field_unsupported")
                    self._capabilities_retry_at = (
                        time.monotonic() + CAPABILITIES_RETRY_SECONDS
                    )
                    body.pop("capabilities")
                    resp = c.post(
                        "/api/v1/dhcp/agents/heartbeat",
                        json=body,
                        headers=self._auth_headers(),
                    )
                if (
                    resp.status_code == 422
                    and "lease_repairs" in body
                    and "lease_repairs" in resp.text
                ):
                    log.warning("heartbeat_lease_repairs_field_unsupported")
                    self._lease_repairs_retry_at = (
                        time.monotonic() + CAPABILITIES_RETRY_SECONDS
                    )
                    body.pop("lease_repairs")
                    resp = c.post(
                        "/api/v1/dhcp/agents/heartbeat",
                        json=body,
                        headers=self._auth_headers(),
                    )
                if (
                    resp.status_code == 422
                    and "applied_subnet_ids" in body
                    and "applied_subnet_ids" in resp.text
                ):
                    log.warning("heartbeat_applied_subnet_ids_field_unsupported")
                    self._applied_field_unsupported = True
                    body.pop("applied_subnet_ids")
                    resp = c.post(
                        "/api/v1/dhcp/agents/heartbeat",
                        json=body,
                        headers=self._auth_headers(),
                    )
                if (
                    resp.status_code == 422
                    and "discover_watch" in body
                    and "discover_watch" in resp.text
                ):
                    log.warning("heartbeat_discover_watch_field_unsupported")
                    self._discover_watch_unsupported = True
                    body.pop("discover_watch")
                    resp = c.post(
                        "/api/v1/dhcp/agents/heartbeat",
                        json=body,
                        headers=self._auth_headers(),
                    )
                if resp.status_code == 422 and "spool" in body and "spool" in resp.text:
                    log.warning("heartbeat_spool_field_unsupported")
                    self._spool_field_unsupported = True
                    body.pop("spool")
                    resp = c.post(
                        "/api/v1/dhcp/agents/heartbeat",
                        json=body,
                        headers=self._auth_headers(),
                    )
                if (
                    resp.status_code == 422
                    and "memory" in body
                    and '"memory"' in resp.text
                ):
                    log.warning("heartbeat_memory_block_unsupported")
                    self._memory_block_unsupported = True
                    body.pop("memory")
                    resp = c.post(
                        "/api/v1/dhcp/agents/heartbeat",
                        json=body,
                        headers=self._auth_headers(),
                    )
            if resp.status_code == 200:
                if "lease_repairs" in body:
                    for path in repair_paths:
                        path.unlink(missing_ok=True)
                data = resp.json()
                rotated = data.get("rotated_token")
                if rotated:
                    self.token_ref[0] = rotated
                    save_token(self.cfg.state_dir, rotated)
                    log.info("dhcp_agent_token_rotated")
            elif resp.status_code in (401, 404):
                # Token invalidated or server row deleted (#2052): re-register
                # from the PSK in this thread. Stopping it made the supervisor
                # exit the container and take Kea down with the agent.
                log.warning("heartbeat_will_rebootstrap", status=resp.status_code)
                reauthenticate(self.cfg, self.token_ref, sent_token)
            else:
                log.warning("heartbeat_failed", status=resp.status_code)
        except httpx.HTTPError as e:
            log.warning("heartbeat_http_error", error=str(e))

    def _auth_headers(self) -> dict[str, str]:
        # #3143 — the process id, so the control plane can keep a displaced
        # process's daemon / config reports off the server row and skip its
        # token rotation.
        return {
            "Authorization": f"Bearer {self.token_ref[0]}",
            AGENT_INSTANCE_HEADER: AGENT_INSTANCE,
            # #4738
            AGENT_KEY_ID_HEADER: key_id(self.cfg.agent_key),
        }

    def run(self) -> None:
        while not self._stop.is_set():
            self.send_once()
            interval = self.cfg.heartbeat_interval + random.uniform(-3, 3)
            self._stop.wait(timeout=max(5.0, interval))
