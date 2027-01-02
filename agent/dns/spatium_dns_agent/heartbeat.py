"""Heartbeat loop — sends liveness + op ACKs, rotates token if requested."""

from __future__ import annotations

import random
import threading
import time
from typing import Any

import httpx
import structlog

from . import __version__, features
from .bootstrap import reauthenticate, retry_host_register
from .cache import save_token
from .config import AgentConfig
from .config_apply import ApplyStatus
from .drivers.base import DriverBase
from .instance import AGENT_INSTANCE, AGENT_INSTANCE_HEADER
from .memory_stats import memory_report
from .oom_watch import cgroup_memory_limit_bytes
from .spool import SpoolManager

log = structlog.get_logger(__name__)


# The control plane's ``ops_ack`` bound (``AgentHeartbeatRequest``).
MAX_ACKS_PER_HEARTBEAT = 5000
# #5367 — a send that times out halves the next batch down to this floor, and
# a success doubles it back. The control plane commits a heartbeat the agent
# gave up on, so resending the same 5000 acks changes nothing server-side
# (a resent ack is a no-op) while the queue head never moves.
MIN_ACKS_PER_HEARTBEAT = 250
# The read timeout of a heartbeat that carries acks: one that applies 5000
# acks and resets stale ops is slower than the bare liveness ping, and a
# timeout here costs a resent batch (#5367). The bare ping keeps 15 s.
HEARTBEAT_TIMEOUT = 15.0
HEARTBEAT_ACK_TIMEOUT = 45.0
# #5366 — acks queued beyond this send the next heartbeat early instead of
# waiting out the interval: the control plane ships no more ops while it holds
# too many unacknowledged, so a slow ack path throttles the whole queue.
ACK_FLUSH_THRESHOLD = 1000
# Never two flush-triggered heartbeats closer together than this.
ACK_FLUSH_MIN_GAP = 2.0
# #7429 — the goodbye of a stopping agent (``supervisor.GOODBYE_WAIT_SECONDS``
# bounds the wait for it as a whole).
GOODBYE_TIMEOUT = 2.0


class HeartbeatClient:
    def __init__(
        self,
        cfg: AgentConfig,
        token_ref: list[str],
        driver: DriverBase | None = None,
        spool_manager: SpoolManager | None = None,
    ):
        # token_ref is a 1-element list so the sync loop can swap the token in place
        self.cfg = cfg
        self.token_ref = token_ref
        self._stop = threading.Event()
        self.pending_acks: list[dict[str, Any]] = []
        # #5367 — (op_id, dispatch, result) of every ack in ``pending_acks``,
        # so an op queued twice (a re-shipped op applied again) is acked once.
        self._ack_keys: set[tuple[Any, Any, Any]] = set()
        self._ack_batch = MAX_ACKS_PER_HEARTBEAT
        # #5366 — set when enough acks are queued that the next heartbeat
        # should not wait out the interval.
        self._flush = threading.Event()
        self.daemon_status: dict[str, Any] = {}
        # #882 — set by SyncLoop (which is constructed after this object and
        # assigns itself in). Its ``as_dict()`` rides the heartbeat's
        # ``config`` field so the control plane can tell a server that is up
        # but running a REVERTED config apart from one that converged.
        # Defaults to an empty ("nothing applied yet", #2258) ApplyStatus so a heartbeat sent before the
        # first sync doesn't report a failure that hasn't happened.
        self.config_apply: ApplyStatus = ApplyStatus()
        # #7660 — ``running_etag`` / ``unserved_zones``, set by the sync loop
        # through ``report_running``; merged into the ``config`` field.
        self.running_report: dict[str, Any] = {}
        self._noted: tuple[dict[str, Any], dict[str, Any]] | None = None
        self._last_send = float("-inf")
        self.failed_ops_count = 0
        # #638 — the driver is only used to probe the DNS daemon's version.
        # Optional so tests (and any caller that just wants liveness) can build
        # a HeartbeatClient without a driver.
        self.driver = driver
        self._daemon_version_cached: str | None = None
        self._daemon_version_attempts = 0
        # #1077 — the durable push spool; its status() rides the heartbeat's
        # ``spool`` field so the control plane can show a backlog replaying
        # (and alert on trims) instead of a silent hole that fills in later.
        self.spool_manager = spool_manager
        # Set when the control plane 422s the ``spool`` field. Its heartbeat
        # request model is ``extra="forbid"``, so a control plane older than
        # #1077 rejects the whole heartbeat — which would turn a new agent
        # against an old control plane into a stale server. Mirrors the DHCP
        # agent's fallback.
        self._spool_field_unsupported = False
        # #3551 — same fallback for the memory limit, which a control plane
        # older than #3551 also refuses (extra="forbid").
        self._memory_field_unsupported = False
        # #4193 — and for the ``memory`` block (container usage + RSS).
        self._memory_block_unsupported = False

    # A failing probe must not be retried forever. Unlike the DHCP agent's
    # ``_kea_version``, which polls a control socket that is legitimately down
    # during cold start, this probe execs the daemon BINARY — if it can't
    # answer, it almost certainly never will. A couple of retries cover a
    # transient fork failure; after that we stop, because the probe is a
    # blocking subprocess on the thread that carries our liveness signal.
    _DAEMON_VERSION_MAX_ATTEMPTS = 3

    def _daemon_version(self) -> str | None:
        """DNS daemon version, probed once (at most a few times) and cached.

        Same purpose as the DHCP agent's ``_kea_version`` (#637): the daemon
        binary cannot change while this process lives, because a new image
        means a new container and a restarted agent — so there is nothing to
        gain from re-probing on every heartbeat.

        Returns None once the attempt budget is spent; the control plane treats
        that as UNKNOWN.
        """
        if (
            self._daemon_version_cached is None
            and self.driver is not None
            and self._daemon_version_attempts < self._DAEMON_VERSION_MAX_ATTEMPTS
        ):
            self._daemon_version_attempts += 1
            self._daemon_version_cached = self.driver.daemon_version()
            if self._daemon_version_cached is None:
                log.debug(
                    "dns_daemon_version_probe_failed",
                    attempt=self._daemon_version_attempts,
                    max_attempts=self._DAEMON_VERSION_MAX_ATTEMPTS,
                )
        return self._daemon_version_cached

    def report_running(self, report: dict[str, Any]) -> None:
        """Take what the agent now runs (#7660) and, when that or the apply
        verdict changed, send the next heartbeat now: a record change of a
        split-horizon group counts as applied, and an ACME wait ends, only once
        this arrives. Called from the sync thread."""
        self.running_report = report
        noted = (report, self.config_apply.as_dict())
        if noted == self._noted:
            return
        self._noted = noted
        self._flush.set()

    def stop(self) -> None:
        self._stop.set()
        self._flush.set()

    def goodbye(self) -> None:
        """Tell the control plane that this agent is being stopped (#7429).

        During a Fleet engine switch it lets the new engine's agent register
        at once. One short call, best effort: a control plane that predates it
        answers 404, and neither that nor a failure changes anything here (in
        particular no re-registration from a process that is ending).
        """
        try:
            with self._client(timeout=GOODBYE_TIMEOUT) as c:
                c.post("/api/v1/dns/agents/goodbye", headers=self._auth_headers())
        except Exception as exc:  # noqa: BLE001 — never costs the exit
            log.info("dns_agent_goodbye_failed", error=str(exc))

    def queue_ack(self, ack: dict[str, Any]) -> None:
        """Queue one op ack for the next heartbeat (#5366, #5367).

        An ack already queued for the same op, dispatch and verdict is dropped,
        and a backlog of ``ACK_FLUSH_THRESHOLD`` acks asks for an early
        heartbeat. Called from the sync thread."""
        key = (ack.get("op_id"), ack.get("dispatch"), ack.get("result"))
        if key in self._ack_keys:
            return
        self._ack_keys.add(key)
        self.pending_acks.append(ack)
        if len(self.pending_acks) >= ACK_FLUSH_THRESHOLD:
            self._flush.set()

    def _client(self, timeout: float = 15.0) -> httpx.Client:
        verify = self.cfg.httpx_verify()
        return httpx.Client(
            base_url=self.cfg.control_plane_url,
            verify=verify,
            timeout=timeout,
            headers=features.headers(),
        )

    def _auth_headers(self) -> dict[str, str]:
        # #2044 — the process id, so the control plane can keep a displaced
        # process's daemon / config reports off the server row.
        return {
            "Authorization": f"Bearer {self.token_ref[0]}",
            AGENT_INSTANCE_HEADER: AGENT_INSTANCE,
        }

    def announce(self) -> None:
        """Name this process to the control plane before the boot apply (#4139).

        The first heartbeat of a new process, sent before the sync loop's
        bootstrap apply (1.4 s to a minute when a zone will not load). Its
        ``X-Spatium-Agent-Instance`` makes the control plane take the server
        over from the previous process and retire that process's stale ``ok``
        now, instead of at the first config poll, which comes only after the
        boot apply. Best effort and short: with the control plane down the
        agent boots from its cache at once (non-negotiable #5), and a control
        plane that predates this simply records an ordinary heartbeat.
        """
        try:
            self.send_once(announce=True)
        except Exception as exc:  # noqa: BLE001 — never costs the boot
            log.warning("dns_agent_announce_failed", error=str(exc))

    def send_once(self, *, announce: bool = False) -> None:
        # #1232 — a snapshot, and only what it holds is removed on success.
        # The sync thread appends acks while this request is in flight, and
        # ``pending_acks.clear()`` after the response dropped any ack appended
        # in that window: the op stayed ``in_flight`` on the control plane
        # with no ack ever coming. The sync thread only ever appends, so the
        # first ``len(acks)`` entries are exactly the ones sent.
        # At most MAX_ACKS_PER_HEARTBEAT: the control plane refuses a longer
        # list (422), and with nothing ever removed the agent would wedge on
        # it for good. Two 5000-op pages can drain between heartbeats; the
        # rest go on the next one.
        acks = list(self.pending_acks[: self._ack_batch])
        body: dict[str, Any] = {
            "agent_version": __version__,
            # #638 — the DNS DAEMON's version (e.g. "5.0.5" / "9.20.26"),
            # distinct from ``agent_version`` (this python agent). The
            # rolling-upgrade preflight needs it: crossing PowerDNS 4.x → 5.x
            # performs a one-way LMDB schema migration, so the operator has to
            # be told before they press Start. None = probe failed; the control
            # plane must treat that as "unknown", never as a specific version.
            "daemon_version": None if announce else self._daemon_version(),
            "daemon": self.daemon_status,
            # #882 — last config-apply verdict. Before #882 this field was
            # sent as a literal ``{}``: declared on the server's request
            # model, accepted, and read by nothing.
            "config": {**self.config_apply.as_dict(), **self.running_report},
            "ops_ack": acks,
            "failed_ops_count": self.failed_ops_count,
        }
        if self.spool_manager is not None and not self._spool_field_unsupported:
            try:
                body["spool"] = self.spool_manager.status()
            except Exception as exc:  # noqa: BLE001 — telemetry must never cost liveness
                log.warning("heartbeat_spool_status_failed", error=str(exc))
        # #3551 — the container's memory limit (None = no limit), which named
        # and this agent share. The control plane compares its estimate of
        # the group's named memory against it and warns before an OOM loop.
        if not self._memory_field_unsupported:
            body["memory_limit_bytes"] = cgroup_memory_limit_bytes()
        # #4193 — what the container and the daemon actually use. Best effort:
        # an unreadable field is left out, and with nothing readable the block
        # is not sent at all.
        if not self._memory_block_unsupported:
            mem = memory_report([self.driver.daemon_pid if self.driver is not None else None])
            if mem is not None:
                body["memory"] = mem
        # #170 Wave C1 — slot / deployment / upgrade-state telemetry
        # used to ship here per Phase 8f-2; now lives on the
        # supervisor's heartbeat (one producer instead of three).
        # The DNS service container drops the host bind mounts in C1
        # so it can no longer read those signals anyway.
        sent_token = self.token_ref[0]
        try:
            timeout = HEARTBEAT_ACK_TIMEOUT if acks else HEARTBEAT_TIMEOUT
            with (self._client(timeout=3.0) if announce else self._client(timeout)) as c:
                resp = c.post(
                    "/api/v1/dns/agents/heartbeat",
                    json=body,
                    headers=self._auth_headers(),
                )
                # An older control plane refuses each newer optional field
                # by name; drop the ones it names and retry once.
                if resp.status_code == 422:
                    dropped = False
                    if "spool" in body and "spool" in resp.text:
                        log.warning("heartbeat_spool_field_unsupported")
                        self._spool_field_unsupported = True
                        body.pop("spool")
                        dropped = True
                    if (
                        "memory_limit_bytes" in body
                        and "memory_limit_bytes" in resp.text
                    ):
                        log.warning("heartbeat_memory_field_unsupported")
                        self._memory_field_unsupported = True
                        body.pop("memory_limit_bytes")
                        dropped = True
                    # Quoted: ``"memory_limit_bytes"`` must not match it.
                    if "memory" in body and '"memory"' in resp.text:
                        log.warning("heartbeat_memory_block_unsupported")
                        self._memory_block_unsupported = True
                        body.pop("memory")
                        dropped = True
                    if dropped:
                        resp = c.post(
                            "/api/v1/dns/agents/heartbeat",
                            json=body,
                            headers=self._auth_headers(),
                        )
            if resp.status_code == 200:
                data = resp.json()
                del self.pending_acks[: len(acks)]
                for sent in acks:
                    self._ack_keys.discard(
                        (sent.get("op_id"), sent.get("dispatch"), sent.get("result"))
                    )
                self._ack_batch = min(MAX_ACKS_PER_HEARTBEAT, self._ack_batch * 2)
                rotated = data.get("rotated_token")
                if rotated:
                    self.token_ref[0] = rotated
                    save_token(self.cfg.state_dir, rotated)
                    log.info("dns_agent_token_rotated")
            elif resp.status_code in (401, 404):
                # Issue #248 / #2052 — 401 = token expired / invalid; 404 =
                # the server row was deleted. Re-register from the PSK in
                # this thread; stopping it would have the supervisor exit the
                # container and stop the daemon that is serving from cache.
                log.warning(
                    "heartbeat_will_rebootstrap",
                    status=resp.status_code,
                    reason=(
                        "token_invalid" if resp.status_code == 401 else "server_missing"
                    ),
                )
                reauthenticate(self.cfg, self.token_ref, sent_token)
            else:
                log.warning("heartbeat_failed", status=resp.status_code)
        except httpx.HTTPError as e:
            if isinstance(e, httpx.TimeoutException) and acks and not announce:
                # #5367 — the server may well have committed this batch; the
                # resend must be cheaper, not identical.
                self._ack_batch = max(MIN_ACKS_PER_HEARTBEAT, self._ack_batch // 2)
            log.warning("heartbeat_http_error", error=str(e), ack_batch=self._ack_batch)

    def run(self) -> None:
        while not self._stop.is_set():
            self._last_send = time.monotonic()
            self.send_once()
            try:
                # #3757 — repeat a host registration an older control plane
                # did not acknowledge; a no-op unless one is armed and due.
                retry_host_register(self.cfg, self.token_ref)
            except Exception as exc:  # noqa: BLE001 — never costs the heartbeat
                log.warning("dns_agent_host_retry_failed", error=str(exc))
            # ±3s jitter on the 30s interval
            interval = self.cfg.heartbeat_interval + random.uniform(-3, 3)
            # #5366 — woken early when a backlog of acks is queued, and
            # (#7660) when what the agent runs changed.
            if self._flush.wait(timeout=max(5.0, interval)) and not self._stop.is_set():
                self._flush.clear()
                since = time.monotonic() - self._last_send
                self._stop.wait(timeout=max(0.0, ACK_FLUSH_MIN_GAP - since))
