"""Supervisor — runs sync + heartbeat + lease-watcher threads.

kea-dhcp4 itself runs as a sibling process under tini in the container; the
agent supervises its own tasks and reloads Kea via the control socket. If any
thread crashes (and doesn't recover), the process exits non-zero so the
container orchestrator restarts us.
"""

from __future__ import annotations

import os
import sys
import threading
import time

import structlog

from . import lease_sync
from .bootstrap import ensure_token
from .config import AgentConfig
from .dhcp_fingerprint import DhcpFingerprintShipper
from .discover_watch import DiscoverWatchController
from .rogue_probe import RogueProbeShipper
from .ha_status import HAStatusPoller
from .iface_watch import InterfaceAddressWatcher, SkippedSocketWatcher
from .heartbeat import HeartbeatClient
from .leases import LeaseWatcher
from .log_shipper import LogShipper
from .mac_sighting import MacSightingShipper
from .metrics import MetricsPoller
from .oom_watch import OomWatch, cgroup_memory_limit_bytes
from .ha_peers import CACHE_FILE_NAME
from .peer_resolve import PeerResolveWatcher
from .ra_sniffer import RASnifferShipper
from .spool import SpoolManager
from .stop_signal import StopSignal
from .sync import SyncLoop, clear_ready_marker

log = structlog.get_logger(__name__)

#: #1077 — the control plane keeps DHCP activity logs 24 h (``prune_logs.py``);
#: a spooled batch older than that would be pruned on arrival.
DEFAULT_LOG_MAX_AGE_HOURS = 24.0

#: Stream → share of ``AGENT_SPOOL_MAX_BYTES``. Relative weights; the manager
#: normalises them. Activity logs dominate by volume. Lease events are the
#: correctness stream (the control plane has no other way to learn a Kea
#: lease), so they get a generous share and no age limit. Metrics are one
#: small row a minute — weeks fit in their share. The rogue-DHCP probe and the
#: HA-state poller are absent on purpose: both push a reading of the present
#: that the next cycle regenerates, so replaying one late would be wrong.
SPOOL_SHARES: dict[str, float] = {
    "dhcp_log": 0.55,
    "lease_events": 0.25,
    "metrics": 0.05,
    "mac_sightings": 0.05,
    "fingerprints": 0.04,
    "ra_observations": 0.06,
    "discover_rates": 0.02,
}

#: #4737 — a DISCOVER-rate window older than this is no longer evidence of a
#: flood (the control plane reads only the last few minutes), so a spooled one
#: is dropped rather than replayed.
DISCOVER_RATES_MAX_AGE_SECONDS = 900.0

#: The longest a stop waits for the threads' last step. The container ends with
#: this process, and the node gives no lease until the next one has started.
STOP_WAIT_SECONDS = 1.0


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
    """The DHCP agent's durable push spool (#1077), one stream per shipper.

    Every stream is declared whether or not its shipper is enabled, so turning
    a sniffer on later never re-divides the byte budget under a backlog.
    """
    manager = SpoolManager(cfg.state_dir)
    for stream, share in SPOOL_SHARES.items():
        age = _log_max_age_seconds() if stream == "dhcp_log" else None
        if stream == "discover_rates":
            age = DISCOVER_RATES_MAX_AGE_SECONDS
        manager.declare(stream, share, max_age_seconds=age)
    return manager


def run(cfg: AgentConfig) -> int:
    # Every start, so it cannot scroll out of view (#1220).
    tls_warning = cfg.tls_warning()
    if tls_warning:
        log.warning("control_plane_tls", detail=tls_warning)

    # #6347 — before the bootstrap, which can wait on the control plane while
    # Kea is already writing leases.
    lease_sync.start((cfg.kea_lease_file, cfg.kea_lease_file_v6))

    _agent_id, token = ensure_token(cfg)
    token_ref = [token]

    spools = build_spool_manager(cfg)
    heartbeat = HeartbeatClient(cfg, token_ref, spool_manager=spools)
    # #2023 — the OOM-kill baseline is read before anything else runs, and the
    # record a previous run left in the state dir is reported from the first
    # heartbeat on, so a crash loop does not read ``ok`` between restarts.
    oom = OomWatch(cfg.state_dir, limit_bytes=cgroup_memory_limit_bytes())
    heartbeat.oom_watch = oom
    # #4139 — name this process to the control plane BEFORE the sync loop's
    # boot apply below, so the server stops reading the previous process's
    # ``ok`` at once rather than at the first poll after the apply.
    heartbeat.announce()
    ha_poller = HAStatusPoller(cfg, token_ref)
    # Construct the watcher first (SyncLoop needs the reference in its
    # ``__init__``), then arm it once the SyncLoop exists. Issue #265 —
    # the old ``syncer_holder[0]`` closure could fire against an empty
    # list if anything in SyncLoop ever invoked the apply path during
    # construction; the explicit ``set_apply_fn`` setter rules that
    # footgun out at compile time.
    peer_watcher = PeerResolveWatcher(
        config_path=cfg.kea_config_path,
        cache_path=cfg.state_dir / CACHE_FILE_NAME,
    )
    # Per-MAC / per-relay DISCOVER rate watch (issue #4737) — opt-in for the
    # same CAP_NET_RAW + scapy reasons as fingerprinting. Counts DISCOVERs per
    # window and ships the sources above a floor; the control plane's
    # ``dhcp_discover_flood`` alert decides what is a flood. #5704 — the
    # config bundle starts and stops it (true while an enabled flood rule
    # exists); DHCP_DISCOVER_WATCH_ENABLED=1 / =0 overrides, empty or unset
    # follows the bundle. Built before the SyncLoop, whose boot from the
    # cached bundle already applies the flag.
    discover_watch = DiscoverWatchController(cfg, token_ref, spools=spools)
    heartbeat.discover_watch_state = discover_watch.state
    syncer = SyncLoop(
        cfg,
        token_ref,
        heartbeat,
        ha_poller=ha_poller,
        peer_watcher=peer_watcher,
        on_bundle=discover_watch.on_bundle,
    )
    # No cached bundle and no poll yet: env override, else off.
    if not discover_watch.seen_bundle:
        discover_watch.apply(None)
    # #1247 — through the sync loop's lock and revert path, re-applying the
    # bundle that is live NOW rather than the watcher's snapshot: a peer-IP
    # re-render Kea refuses must be reverted and reported like any other,
    # and must never put an older bundle back over a newer one.
    peer_watcher.set_apply_fn(
        lambda _bundle, reload_kea=True: syncer.peer_addresses_changed()
    )
    # #4428 — Kea binds a socket per interface address at load time and never
    # again; re-open them when a served interface's address changes.
    iface_watch = InterfaceAddressWatcher(cfg.kea_config_path, syncer.reopen_sockets)
    # #6154 — and the interfaces Kea skipped as down when it last loaded one.
    skipped_watch = SkippedSocketWatcher(
        {
            "dhcp4": (cfg.kea_control_socket, cfg.kea_config_path),
            "dhcp6": (cfg.kea_control_socket_v6, cfg.kea_config_path_v6),
        },
        syncer.add_interface,
    )
    leases = LeaseWatcher(cfg, token_ref, heartbeat, spool=spools.get("lease_events"))
    heartbeat.pending_provider = leases.pending_status
    metrics = MetricsPoller(cfg, token_ref, spool=spools.get("metrics"))
    log_shipper = LogShipper(cfg, token_ref, spool=spools.get("dhcp_log"))

    # Passive DHCP fingerprinting is opt-in (Phase 2 device profiling).
    # Default off because:
    #   1. The container needs CAP_NET_RAW to bind the BPF socket, and
    #      we don't want to silently fail when the cap isn't granted.
    #   2. scapy is a heavyweight import — we don't want the cost on
    #      deployments that aren't using fingerprinting.
    # Operators flip DHCP_FINGERPRINT_ENABLED=1 in their compose env
    # to turn it on; the cap_add must be set in the compose override
    # too (see docs/deployment/DOCKER.md).
    fingerprint_enabled = os.environ.get("DHCP_FINGERPRINT_ENABLED", "0") == "1"
    fingerprint_shipper: DhcpFingerprintShipper | None = None
    if fingerprint_enabled:
        fingerprint_shipper = DhcpFingerprintShipper(
            cfg, token_ref, spool=spools.get("fingerprints")
        )
        log.info("dhcp_fingerprint_enabled")

    # Active rogue-DHCP probe (issue #370) — opt-in for the same CAP_NET_RAW +
    # scapy reasons as fingerprinting. Broadcasts a DISCOVER on an interval and
    # ships observed OFFERs so the control plane can flag unknown responders.
    rogue_probe_enabled = os.environ.get("DHCP_ROGUE_PROBE_ENABLED", "0") == "1"
    rogue_probe: RogueProbeShipper | None = None
    if rogue_probe_enabled:
        rogue_probe = RogueProbeShipper(cfg, token_ref)
        log.info("dhcp_rogue_probe_enabled")

    # Arpwatch-style L2 sighting sniffer (issue #459, Phase 3) — opt-in for the
    # same CAP_NET_RAW + scapy reasons as fingerprinting. Observes source MACs
    # on the wire (ARP + IPv6 ND) even for devices that never do DHCP, and ships
    # first-sightings so the control plane can flag them as new devices.
    mac_sighting_enabled = os.environ.get("DHCP_MAC_SIGHTING_ENABLED", "0") == "1"
    mac_sighting_shipper: MacSightingShipper | None = None
    if mac_sighting_enabled:
        mac_sighting_shipper = MacSightingShipper(
            cfg, token_ref, spool=spools.get("mac_sightings")
        )
        log.info("dhcp_mac_sighting_enabled")

    # Passive IPv6 Router-Advertisement sniffer (issue #524) — opt-in for the
    # same CAP_NET_RAW + scapy reasons as fingerprinting. Observes ICMPv6
    # type-134 RAs and ships them so the control plane can flag unknown routers
    # (rogue_ra alert).
    ra_sniffer_enabled = os.environ.get("DHCP_RA_SNIFFER_ENABLED", "0") == "1"
    ra_sniffer_shipper: RASnifferShipper | None = None
    if ra_sniffer_enabled:
        ra_sniffer_shipper = RASnifferShipper(
            cfg, token_ref, spool=spools.get("ra_observations")
        )
        log.info("dhcp_ra_sniffer_enabled")

    threads = [
        threading.Thread(target=syncer.run, name="sync", daemon=True),
        threading.Thread(target=heartbeat.run, name="heartbeat", daemon=True),
        threading.Thread(target=leases.run, name="leases", daemon=True),
        threading.Thread(target=ha_poller.run, name="ha-status", daemon=True),
        threading.Thread(target=peer_watcher.run, name="peer-resolve", daemon=True),
        threading.Thread(target=iface_watch.run, name="iface-watch", daemon=True),
        threading.Thread(target=skipped_watch.run, name="skipped-watch", daemon=True),
        threading.Thread(target=metrics.run, name="metrics", daemon=True),
        threading.Thread(target=log_shipper.run, name="log-shipper", daemon=True),
    ]
    if fingerprint_shipper is not None:
        threads.append(
            threading.Thread(
                target=fingerprint_shipper.run,
                name="dhcp-fingerprint",
                daemon=True,
            )
        )
    if rogue_probe is not None:
        threads.append(
            threading.Thread(target=rogue_probe.run, name="rogue-probe", daemon=True)
        )
    if mac_sighting_shipper is not None:
        threads.append(
            threading.Thread(
                target=mac_sighting_shipper.run,
                name="mac-sighting",
                daemon=True,
            )
        )
    if ra_sniffer_shipper is not None:
        threads.append(
            threading.Thread(
                target=ra_sniffer_shipper.run,
                name="ra-sniffer",
                daemon=True,
            )
        )
    for t in threads:
        t.start()

    # #6687: the handler only leaves a note. Everything a stop needs is done
    # below, once the loop has seen it.
    stopping = StopSignal()
    stopping.install()

    while not stopping.wait(1.0):
        # #2023 — Kea is not our child (the entrypoint supervises it), so the
        # cgroup's OOM counter is the only way to see it die to the limit.
        # Telemetry must never cost the supervisor loop.
        try:
            oom.poll()
        except Exception as exc:  # noqa: BLE001
            log.warning("dhcp_oom_poll_failed", error=str(exc))
        # If any critical thread died, bubble up so the container restarts.
        dead = [t.name for t in threads if not t.is_alive()]
        if dead:
            log.error("dhcp_agent_thread_died", threads=dead)
            # #1043 — stop claiming readiness on the way out. The container
            # exit is what actually restarts us, but the kea entrypoint used
            # to outlive this return, leaving a Ready pod with no agent in it.
            # Clearing the marker makes that state visible rather than green.
            clear_ready_marker(cfg.state_dir)
            return 2

    log.info("dhcp_agent_signal_received")
    heartbeat.stop()
    syncer.stop()
    leases.stop()
    ha_poller.stop()
    peer_watcher.stop()
    iface_watch.stop()
    skipped_watch.stop()
    metrics.stop()
    log_shipper.stop()
    if fingerprint_shipper is not None:
        fingerprint_shipper.stop()
    if rogue_probe is not None:
        rogue_probe.stop()
    if mac_sighting_shipper is not None:
        mac_sighting_shipper.stop()
    if ra_sniffer_shipper is not None:
        ra_sniffer_shipper.stop()
    discover_watch.stop()
    # A thread that holds lease events or log lines sends them, or spools them,
    # as its last step. Not so the sync thread: it is in its long poll, and an
    # apply that is cut short is done again when the agent starts.
    until = time.monotonic() + STOP_WAIT_SECONDS
    for t in threads:
        if t.name != "sync":
            t.join(max(0.0, until - time.monotonic()))
    # The next agent on this node claims readiness for itself.
    clear_ready_marker(cfg.state_dir)
    log.info("dhcp_agent_exiting")
    return 0


def main_entry() -> int:
    cfg = AgentConfig.from_env()
    cfg.state_dir.mkdir(parents=True, exist_ok=True)
    return run(cfg)


if __name__ == "__main__":
    sys.exit(main_entry())
