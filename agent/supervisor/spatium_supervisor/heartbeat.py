"""Periodic heartbeat to the control plane (#170 Wave C1).

Replaces the appliance-host telemetry the DNS / DHCP service agents
used to ship on their own per-row heartbeats in #138 Phase 8f-2. The
supervisor is now the single producer; service-container heartbeats
keep carrying service-level state (last_seen, agent_version, server
identity) but the appliance-host block (slot, deployment_kind,
upgrade state, snmpd/chrony status) lives here.

Loop shape:

1. Snapshot ``appliance_state.collect()`` for telemetry.
2. POST to ``/api/v1/appliance/supervisor/heartbeat`` with the
   appliance_id + telemetry + capabilities.
3. Backend persists + returns ``{desired_appliance_version,
   desired_slot_image_url, reboot_requested}``.
4. Compare desired to the local state; fire trigger files via
   ``appliance_state.maybe_fire_*``. Idempotent — trigger-file
   presence guards against double-firing.
5. Sleep ``heartbeat_interval_seconds``; repeat.

Auth: session-token interim. The supervisor cached the cleartext
token from the register response; we present it on every heartbeat
until the cert-issuance path lands the mTLS switch in C2/D. Approved
appliances no longer carry a session_token server-side; the backend
accepts heartbeat from any approved row in this interim window
(see SupervisorHeartbeatRequest docstring).

Network failures are logged but never raise into the caller — the
loop keeps running so a transient control-plane outage doesn't kill
the supervisor.
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
import time
import uuid
from collections.abc import Callable, Iterable
from functools import partial
from pathlib import Path
from typing import TYPE_CHECKING, Any

import httpx
import structlog

from . import appliance_state, approval_state, etcd_evict, firewall_peer_audit, watchdog
from . import cp_tls
from . import sealed_token
from .cert_auth import (
    JSON_CONTENT_TYPE,
    build_auth_headers,
    encode_json,
    load_cert,
    note_control_plane_signature_support,
    save_cert,
)
from .config import SupervisorConfig
from .firewall_renderer import FirewallProfile, render_drop_in
from .identity import Identity
from .role_orchestrator import (
    compute_target_env,
    probe_port_conflicts,
    render_env_file,
)

# Issue #183 Phase 7 — k3s-only lifecycle. The pre-Phase-7 dispatcher
# (compose vs k3s on ``detect_runtime()``) is gone with the rest of
# docker; this is the only path now.
from .service_lifecycle import (
    LifecycleResult,
    apply_role_assignment,
    reconcile_node_labels,
    record_shared_chart_hold,
    role_release_fingerprint,
    tear_down_supervised_services,
)

if TYPE_CHECKING:
    from . import k8s_api

log = structlog.get_logger(__name__)

# #170 Wave C2 — role-driven compose env file. Written under the
# supervisor's state-dir so it survives slot swaps; the operator's
# baked compose file references it via ``--env-file`` (Wave C3
# subprocess piece). C2 ships only the env render; C3 wires the
# actual ``docker compose up -d`` invocation.
_ROLE_ENV_FILENAME = "role-compose.env"
# #2801 — read by the re-register path in ``__main__``.
ROLE_ENV_FILENAME = _ROLE_ENV_FILENAME

# #170 Wave C3 — nftables drop-in path. Lives under /etc/nftables.d
# (bind-mounted rw on the supervisor compose entry). The host's
# Phase 9 trigger-file path used by spatium-firewall-reload.path on
# the host. Mounted into the supervisor pod via the
# /var/lib/spatiumddi-host/release-state hostPath bind (same dir
# used by snmp / chrony / slot-upgrade triggers). Writing to this
# path = "host runner please re-render".
_NFT_TRIGGER_PATH = Path("/var/lib/spatiumddi-host/release-state/firewall-pending")
_NFT_APPLIED_HASH_PATH = Path(
    "/var/lib/spatiumddi-host/release-state/firewall-applied-hash"
)

# #272 — in-cluster control-plane API Service. Every control-plane
# node runs the api Deployment behind this headless-routable
# ClusterIP Service, so a supervisor that is itself a cluster member
# should heartbeat *the cluster*, not the seed node's IP that was
# baked into CONTROL_PLANE_URL at install/join time. Reasons:
#   * The seed IP is a single point of failure — if that one node is
#     down, every other node's supervisor would lose its control
#     plane even though the api is healthy on the surviving nodes.
#   * kube-proxy load-balances the Service across all ready api pods,
#     so heartbeats spread across the cluster instead of hammering
#     one node.
# Remote (off-cluster) DNS/DHCP agents keep using their configured
# CONTROL_PLANE_URL — ideally the MetalLB VIP — since they have no
# in-cluster DNS to resolve the .svc name. See
# ``_effective_control_plane_url`` for the member-vs-remote split.
# Trailing dot is load-bearing (#777). Without it the name has 4 dots, which
# is under the pod's ``ndots:5``, so the resolver walks its search list first —
# and kubelet appends the NODE's own DHCP search domain to every pod's list. If
# that domain's zone answers NOERROR/NODATA (rather than NXDOMAIN) for a
# nonexistent name — Cloudflare-hosted zones do, among others — musl stops the
# walk there and returns EAI_NODATA without ever trying the bare name. The
# supervisor then never registers, on a network it has no control over. The dot
# makes the name absolute and skips the search list entirely.
_IN_CLUSTER_CONTROL_PLANE_URL = (
    "http://spatium-control-spatiumddi-api.spatium.svc.cluster.local.:8000"
)


def _is_control_plane_member() -> bool:
    """True when this supervisor runs on a node that is part of the
    control-plane k3s cluster (the seed itself, or an appliance that
    has been promoted and finished joining).

    Two independent signals, either is sufficient:
      * ``detect_appliance_variant() == "control-plane"`` — the node
        was installed as a control-plane seed.
      * ``read_cluster_join_state()[0] == "ready"`` — an appliance
        that was promoted into the control plane and whose host
        runner has reported the join completed (or has refused its
        leave since, #5632: such a node is still a member).
    """
    return appliance_state.is_control_plane_member()


# #3645 — the node-local api Service (``internalTrafficPolicy: Local``). Plain
# http is only ever sent to the api pod on this node, so it never crosses the
# node LAN (pod traffic between nodes is flannel host-gw: routed, not
# encrypted). A control plane that predates the Service has no such name; the
# lookup fails and ``_effective_control_plane_url`` falls back like it does for
# a node with no ready api pod of its own.
_IN_CLUSTER_NODE_LOCAL_URL = (
    "http://spatium-control-spatiumddi-api-local.spatium.svc.cluster.local.:8000"
)

# #4430 — the same two Services over TLS. The api pod carries a TLS sidecar
# (``api.tlsListener``) that serves the web-UI certificate on 8443; the
# supervisor verifies it against the pin ``cp_tls`` already keeps. Plain http
# above stays only as the upgrade-window fallback and for older supervisors.
_IN_CLUSTER_NODE_LOCAL_TLS_URL = (
    "https://spatium-control-spatiumddi-api-local.spatium.svc.cluster.local.:8443"
)
_IN_CLUSTER_CONTROL_PLANE_TLS_URL = (
    "https://spatium-control-spatiumddi-api.spatium.svc.cluster.local.:8443"
)
_LOCAL_URLS = (_IN_CLUSTER_NODE_LOCAL_URL, _IN_CLUSTER_NODE_LOCAL_TLS_URL)
_CLUSTER_TLS_URLS = (_IN_CLUSTER_NODE_LOCAL_TLS_URL, _IN_CLUSTER_CONTROL_PLANE_TLS_URL)

#: Marker (under the state dir's ``tls/``) written by the first heartbeat that
#: succeeded over the api's TLS listener. It ends the upgrade window for this
#: node: from then on a failing TLS attempt never falls back to plain http.
_API_TLS_SEEN = "api-tls-seen"
#: How long after a TLS attempt found no listener (an api that predates
#: ``api.tlsListener``) the supervisor stays on plain http before asking again.
_API_TLS_RETRY_S = 300.0

_api_tls: dict[str, Any] = {"seen": False, "http_until": 0.0}


def _api_tls_seen(cfg: SupervisorConfig) -> bool:
    if _api_tls["seen"]:
        return True
    if (Path(getattr(cfg, "state_dir", "/nonexistent")) / "tls" / _API_TLS_SEEN).exists():
        _api_tls["seen"] = True
    return bool(_api_tls["seen"])


def _api_tls_active(cfg: SupervisorConfig) -> bool:
    """Whether the in-cluster api is addressed over TLS right now: always once
    a TLS heartbeat has succeeded, and otherwise unless the last attempt found
    no listener (the rolling-upgrade window, see ``_API_TLS_RETRY_S``)."""
    return _api_tls_seen(cfg) or time.monotonic() >= _api_tls["http_until"]


def _note_api_tls_ok(cfg: SupervisorConfig) -> None:
    if _api_tls["seen"]:
        return
    _api_tls["seen"] = True
    try:
        marker = Path(cfg.state_dir) / "tls" / _API_TLS_SEEN
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.write_text("1\n", encoding="ascii")
    except OSError as exc:
        log.warning("supervisor.control_plane.api_tls_marker_unwritten", error=str(exc))
    log.info("supervisor.control_plane.api_tls_active")


def _note_api_tls_missing(cfg: SupervisorConfig) -> bool:
    """A TLS attempt to the in-cluster api could not connect. Inside the upgrade
    window (no TLS heartbeat has ever succeeded here) the api is taken to predate
    the listener: stay on plain http for ``_API_TLS_RETRY_S``. Returns whether
    that applied; after the window it never does."""
    if _api_tls_seen(cfg):
        return False
    _api_tls["http_until"] = time.monotonic() + _API_TLS_RETRY_S
    log.warning(
        "supervisor.control_plane.api_tls_unavailable",
        detail=(
            "no TLS listener on the api yet (an api from before api.tlsListener, "
            "i.e. mid rolling upgrade): using plain http node-locally for now"
        ),
    )
    return True

# Connection failures to the node-local Service before the supervisor stops
# using it, and how long it then waits before trying it again. One is enough:
# the Service has no endpoint only while this node has no ready api pod.
_LOCAL_API_FAIL_THRESHOLD = 1
_LOCAL_API_RETRY_S = 60.0
# A node with no ready api pod makes the Service DROP traffic (no refusal), so
# the node-local attempt must not wait out the request timeout to find out.
_LOCAL_API_CONNECT_TIMEOUT_S = 4.0

_local_api: dict[str, Any] = {"failures": 0, "last_failure": 0.0, "fallback_logged": False}


def note_local_api_result(url: str, ok: bool) -> None:
    """Record whether a call to the node-local Service reached an api pod.

    ``ok`` is True for any HTTP answer (even a 5xx: the pod is there) and
    False for a connection-level failure. Calls to any other URL are ignored.
    """
    if not url.startswith(_LOCAL_URLS):
        return
    if ok:
        if _local_api["failures"] >= _LOCAL_API_FAIL_THRESHOLD:
            log.info("supervisor.control_plane.node_local_restored")
            # #4223: a pin refresh that failed while this path was down is
            # owed now, not after its backoff.
            cp_tls.request_pin_refresh()
        _local_api["failures"] = 0
        _local_api["fallback_logged"] = False
        return
    _local_api["failures"] += 1
    _local_api["last_failure"] = time.monotonic()


def _local_api_usable() -> bool:
    if _local_api["failures"] < _LOCAL_API_FAIL_THRESHOLD:
        return True
    # Down: use the fallback, but let one call through now and then so a
    # restarted local api pod is picked up again.
    return time.monotonic() - _local_api["last_failure"] >= _LOCAL_API_RETRY_S


def _fallback_client(cfg: SupervisorConfig, url: str) -> httpx.Client | None:
    """The client for the same-call fallback attempt to ``url``.

    Built from the pin file as it is now, exactly as the ordinary heartbeat
    client for that URL is. A TLS target with nothing pinned yet gets no
    client at all (the caller skips the attempt) rather than one that
    verifies against the system trust store.
    """
    if (
        not cp_tls.skip_verify()
        and cp_tls.tls_url(url) is not None
        and cp_tls.load_pins(cfg.state_dir) is None
    ):
        return None
    return cp_tls.client(cfg.state_dir, url, first_contact=False)


def _effective_control_plane_url(cfg: SupervisorConfig) -> str:
    """Resolve the heartbeat target.

    Cluster members talk to the api pod on their own node through the
    node-local Service (#3645), over TLS against the pinned certificate (#4430;
    plain http only inside the rolling-upgrade window, see ``_api_tls_active``).
    While that node has no ready api pod, they use the configured
    ``CONTROL_PLANE_URL``, which goes over https against the pinned
    certificate (``cp_tls``), never plain http across the node LAN. A
    member with none configured (the seed: firstboot writes it empty on a
    control-plane install) uses the cluster-wide api Service, as it did
    before #3645, so no node is ever left without a path. Everyone else
    uses the configured URL. Returns ``""`` only when a non-member has no
    configured URL — the caller skips the heartbeat.
    """
    if not _is_control_plane_member():
        return cfg.control_plane_url
    tls = _api_tls_active(cfg)
    if _local_api_usable():
        return _IN_CLUSTER_NODE_LOCAL_TLS_URL if tls else _IN_CLUSTER_NODE_LOCAL_URL
    fallback = cfg.control_plane_url or (
        _IN_CLUSTER_CONTROL_PLANE_TLS_URL if tls else _IN_CLUSTER_CONTROL_PLANE_URL
    )
    if not _local_api["fallback_logged"]:
        _local_api["fallback_logged"] = True
        log.warning("supervisor.control_plane.node_local_unavailable", fallback=fallback)
    return fallback


# Issue #183 Phase 7 — capability reporting is now trivially true on
# any baked appliance. The slot's containerd content store is
# preloaded with every service image (see appliance/scripts/bake-
# images.sh + k3s's airgap-images auto-import). If we got far enough
# to be sending heartbeats, the images are there. Hardcoded to True
# instead of probing /var/run/docker.sock (which doesn't exist
# anymore — the appliance is k3s-only).
#
# Issue #566 — ``can_run_looking_glass`` (the BGP Looking Glass
# collector, GoBGP) joins this tuple rather than getting its own
# bespoke always-true literal (like ``can_run_observer`` below): it
# has a real service container (the ``looking-glass`` image), baked
# into every slot per decision D3, so it belongs alongside DNS/DHCP.
_CAPABILITY_FLAGS = (
    "can_run_dns_bind9",
    "can_run_dns_powerdns",
    "can_run_dns_technitium",
    "can_run_dhcp",
    "can_run_looking_glass",
)


def _detect_storage_type() -> str:
    """Return ``"ssd"`` / ``"hdd"`` / ``"unknown"`` for the host's
    root block device.

    Phase 10 follow-up: the supervisor runs inside a k3s pod so its
    own /proc/mounts shows ``overlay`` mounted at / — the
    ``/dev/<name>`` parse below always falls through to "unknown".
    Fix: firstboot writes a sidecar at /var/lib/spatiumddi-host/
    release-state/host-storage-type (mounted into the pod via the
    existing release-state hostPath) with the host-detected value.
    Read that first; fall back to in-pod detection for non-
    appliance deployments where the sidecar isn't present.
    """
    sidecar = Path("/var/lib/spatiumddi-host/release-state/host-storage-type")
    if sidecar.exists():
        try:
            value = sidecar.read_text(encoding="utf-8").strip()
            if value in ("ssd", "hdd", "unknown"):
                return value
        except OSError as exc:
            # Sidecar present but unreadable (permissions / mid-write).
            # Fall through to in-pod detection below; log so a recurring
            # bind-mount permission regression doesn't stay hidden.
            log.debug(
                "supervisor.storage_type.sidecar_read_failed",
                path=str(sidecar),
                error=str(exc),
            )
    try:
        with open("/proc/mounts", "r", encoding="utf-8") as fh:
            for line in fh:
                parts = line.split()
                if len(parts) >= 2 and parts[1] == "/":
                    dev = parts[0]
                    if dev.startswith("/dev/"):
                        name = dev[5:]
                        while name and name[-1].isdigit():
                            name = name[:-1]
                        if name.endswith("p"):
                            name = name[:-1]
                        rot_path = f"/sys/block/{name}/queue/rotational"
                        try:
                            with open(rot_path, "r", encoding="utf-8") as r:
                                return "hdd" if r.read().strip() == "1" else "ssd"
                        except OSError:
                            return "unknown"
                    break
    except OSError:
        pass
    return "unknown"


def _detect_host_nics() -> list[str]:
    """Host NIC names for ``capabilities.host_nics`` (#2884).

    Delegates to ``appliance_state.host_network_interfaces()`` — the
    udev-based source that also feeds ``appliance.host_interfaces`` — so
    Fleet's "Host NICs" and the packet-capture picker can never disagree.
    The supervisor pod is not ``hostNetwork``, so reading its own
    ``/sys/class/net`` (the old implementation) reported the pod's
    ``eth0``, which does not exist on the host.
    """
    return appliance_state.host_network_interfaces()


def _capabilities_payload() -> dict[str, Any]:
    """Build the supervisor-capabilities block reported on every
    heartbeat. Matches the schema in issue #170 ("Multi-role +
    capability reporting"):

    * ``can_run_dns_bind9`` / ``can_run_dns_powerdns`` /
      ``can_run_dns_technitium`` / ``can_run_dhcp`` /
      ``can_run_looking_glass`` — hardcoded
      ``True`` post-Phase-7 (looking-glass joins under #566). The
      slot's containerd content store is preloaded with every
      service image; if we're heartbeating, the images are there.
    * ``can_run_observer`` — always true. The observer role is a
      pure supervisor-side metrics/log shipper with no separate
      service container, so any approved supervisor can run it.
    * ``has_baked_images`` — true on appliance deployments. The
      slot's ``/var/lib/rancher/k3s/agent/images/*.tar.zst`` archives
      pre-load containerd; nothing pulls at runtime.
    * ``supervisor_version`` — packaging metadata.
    * ``cpu_count`` / ``memory_mb`` — host capacity from /proc.
    * ``storage_type`` — ``"ssd"`` / ``"hdd"`` / ``"unknown"``.
    * ``host_nics`` — the host's NIC names (udev, same list as
      ``host_interfaces``; loopback / pod veths / docker filtered).
    """
    out: dict[str, Any] = {
        "has_baked_images": appliance_state.detect_deployment_kind() == "appliance",
        "supervisor_version": _supervisor_version(),
        # observer is always compatible (#170 multi-role table:
        # "always compatible") — no service container needed, the
        # supervisor itself is the observer.
        "can_run_observer": True,
        # #3631 — this supervisor sends a join-token key in its signed
        # heartbeat and opens ``desired_k3s_join_token_sealed``. A control
        # plane refuses to promote a node whose supervisor does not say so,
        # since it would never be handed the join token.
        "sealed_join_token": True,
        # Registrations are signed with the supervisor's own key; once a row
        # has reported this, an unsigned registration of it is refused.
        "register_proof": True,
        # #5368 — this appliance ships the spatiumddi-k3s-cert-rotate host
        # runner and fires it on ``rotate_k3s_certs``; the control plane hands
        # a renewal grant only to a node that says so.
        "k3s_cert_rotate": appliance_state.detect_deployment_kind() == "appliance",
    }
    # Every baked appliance has every service image preloaded; the
    # control plane's role-checkbox UI uses these flags to gate
    # operator choice, and the answer is "yes, you can pick any role".
    for cap_field in _CAPABILITY_FLAGS:
        out[cap_field] = True
    try:
        import os

        cpu = os.cpu_count()
        if cpu is not None:
            out["cpu_count"] = cpu
    except Exception:  # noqa: BLE001
        pass
    try:
        # /proc/meminfo is small + parseable without psutil.
        with open("/proc/meminfo", "r", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("MemTotal:"):
                    kb = int(line.split()[1])
                    out["memory_mb"] = kb // 1024
                    break
    except OSError:
        pass
    out["storage_type"] = _detect_storage_type()
    out["host_nics"] = _detect_host_nics()
    return out


def _supervisor_version() -> str:
    from . import __version__

    return __version__


# #170 Wave E — periodic service-container watchdog. Heartbeat
# carries the watchdog's last verdict to the control plane (one
# entry per assigned compose service). Watchdog itself fires every
# ``_WATCHDOG_INTERVAL_S`` (5 min by default) — same shape as the
# firewall drift check below: a short throttled run shared across
# multiple heartbeats so the watchdog signal is fresh without
# spamming the docker daemon every minute.
_WATCHDOG_INTERVAL_S = 300.0  # 5 minutes
_last_watchdog_at: float = 0.0
# #2833 — while any service reads missing / starting the verdict is likely to
# change within seconds (a pod coming up), so re-check this soon rather than
# holding it for the full interval.
_WATCHDOG_RECHECK_S = 20.0
_cached_role_health: dict[str, Any] = {}

# #285 Phase 5 — throttle for the warn-only etcd/peer-drift cross-check.
_PEER_DRIFT_INTERVAL_S = 300.0  # 5 minutes
_last_peer_drift_at: float = 0.0

# #272 Phase 9 — names this seed has evicted but the backend hasn't yet
# confirmed cleared. Reported on each heartbeat request; pruned once the
# backend drops the name from its evict list. #1284 — "evicted" means the
# node's etcd member is gone (etcd_evict), not only its k8s Node.
_evicted_pending: set[str] = set()
# #1284 — names whose k8s Node this seed already deleted (or found absent),
# still waiting for etcd to drop the member; and why, per name, reported as
# ``evict_pending`` so the row shows it.
_nodes_deleted: set[str] = set()
_evict_reasons: dict[str, str] = {}
# #3020 — the seed's housekeeping writes the two reports above on its worker
# (``_Housekeeper``) and the next heartbeat's body reads them, possibly while
# that work is still running. Held only around those reads and writes, never
# across a kube API call.
_evict_lock = threading.Lock()
_etcd_evictions = etcd_evict.EtcdEvictions()

# #1058 — hostnames whose stranded CNPG claims the reclaim still owes (a
# deferral: the instance was the primary, or the Cluster named none). Handed
# back to the sweep as evicted names next tick so it scans past its
# "Postgres is whole" early-out; cleared by the tick that settles them.
_stranded_pending: set[str] = set()

# #2132 — CNPG instances seen looping on WAL they can never get, and since
# when (``k8s_api.reclone_stuck_postgres_instances``). Module state: a
# supervisor restart starts each clock again, which only delays a re-clone.
_stuck_postgres: dict[str, k8s_api.StuckSighting] = {}
# What has been logged per looping instance ("looping" at info on the first
# tick, "stuck" at warning once the loop has held STUCK_REPORT_AFTER_S), so
# each is logged once and not on every tick after.
_stuck_postgres_reported: dict[str, str] = {}
# The held reason last logged per due instance that is NOT re-cloned (its WAL
# still exists, or that cannot be told), so each reason is logged once.
_stuck_postgres_held: dict[str, str] = {}
# Why the primary's slot state could not be read (the CA ConfigMap missing,
# the status endpoint's certificate not verifying against the cluster CA, the
# endpoint unreachable), each logged once until a read succeeds; "ok" once a
# verified read has been logged.
_slot_state_logged: set[str] = set()

# #6325 — the replica Job seen keeping an absent primary away (or the claim it
# left), and when the last Job was deleted (``k8s_api.repair_join_blocked_primary``). Module
# state: a supervisor restart starts the wait again.
_blocking_join: dict[str, k8s_api.BlockingJoinSighting] = {}
_blocking_join_deleted_at: float | None = None
# What was last logged for it, so each state is logged once.
_blocking_join_logged: str = ""

# #6439: the same two for a replica Job whose volume claim is gone
# (``k8s_api.delete_claimless_replica_job``). A clock of its own: neither repair
# starts or ends the other's wait.
_claimless_job: dict[str, k8s_api.BlockingJoinSighting] = {}
_claimless_job_logged: str = ""

# #1541 — slot-image mirror claims the seed deleted off an evicted node and
# still owes the cluster a fresh copy of (``{claim_name: manifest}``). Nothing
# else re-creates them — the claim is a plain Helm-owned PVC — so they are
# retried every tick until the old claim has finished terminating. Module
# state: a restart in between leaves the claim missing until the next Helm
# upgrade of the control-plane release, which re-creates absent objects.
_mirror_claims_owed: dict[str, dict] = {}

# #2404: what the Redis reclaim (_reclaim_stranded_redis) keeps between seed
# ticks. The hostnames a failed sweep still owes, handed back next tick (as
# ``_stranded_pending`` is for Postgres) and freed there while the Node list
# still lacks them, so an outage drops no eviction and a node that rejoined
# under the name keeps its replica; and the kinds of failure logged since the
# last clean sweep (the request and its status, never the answer's body), so
# one that repeats tick after tick is logged once. A restart forgets both, and
# the sweep needs neither to converge: it finds a stranded claim from the Node
# list.
_redis_stranded_pending: set[str] = set()
_redis_failures_logged: set[str] = set()
# Review of #2433: the most kinds kept between clean sweeps. One more starts
# them over, so the set cannot grow with an outage, however long.
_REDIS_FAILURE_KINDS_KEPT = 8


class _ReplaceHold:
    """#1059 — the CloudNativePG size hold a dead-node replace arms (and,
    #1313, the size the whole release renders: see :func:`_release_size`).

    ``/fleet/control-plane/{id}/replace`` drops the replaced row from the
    committed control-plane count at once and asks the seed to evict its
    Node, so from the eviction tick until the replacement is promoted the
    count the heartbeat carries is one short of what the cluster is
    committed to — and a replace is never a scale-down by intent (the
    product refuses an even count). #1541 — a demoted node's ``left`` is an
    eviction too now (the seed deletes its stale Node and confirms etcd), so
    an eviction tick is no longer a replace tick by construction: the backend
    names the Replaces in ``replace_node_names`` (:func:`_replace_names`),
    and only those arm the hold. A demote's cleanup must not — nothing is
    coming to fill the slot, and armed on it neither release below could
    fire, which held a cluster demoted to one node at three of everything
    (see :class:`_DemoteShrink` for what a demote gets instead). The hold is
    armed on a replace tick and kept until the count is back at the size CNPG has
    (``settle``: the replacement settled) or the operator shrinks the
    control plane below the count the eviction tick carried (a deliberate
    demote: the slot is abandoned). Module state, like ``_evicted_pending``:
    a supervisor restart mid-replace forgets it, and ``patch_cnpg_instances``'s
    own readiness guard covers the rest of the install window (the Cluster
    is not whole until the replacement joins) — except when what is left is one
    node and one member, where no copy can be made and it scales down (#6269).
    """

    def __init__(self) -> None:
        self.armed = False
        self.cp_size = 0
        self.nodes: list[str] = []

    def _why(self, cp_size: int) -> str:
        return (
            f"replacing {self.nodes}: the committed count {cp_size} is short until the "
            "replacement is promoted"
        )

    def reason(self, evict_names: Iterable[str], cp_size: int) -> str:
        """Arm (or re-arm) on an eviction tick; otherwise why this tick must
        not scale CNPG down, or ``""`` when it may."""
        evicting = sorted(str(n) for n in evict_names if n)
        if evicting:
            self.armed, self.cp_size, self.nodes = True, cp_size, evicting
            return self._why(cp_size)
        if not self.armed:
            return ""
        if cp_size < self.cp_size:
            # Below what the eviction left: the operator demoted on purpose.
            self.clear()
            return ""
        return self._why(cp_size)

    def settle(self, cp_size: int, current_spec: int | None) -> None:
        """Release once the committed count is back at (or above) the size
        CNPG has — ``current_spec`` is ``spec.instances`` as the tick read it;
        an unreadable Cluster keeps the hold."""
        if self.armed and current_spec is not None and cp_size >= current_spec:
            self.clear()

    def clear(self) -> None:
        self.armed, self.cp_size, self.nodes = False, 0, []


_replace_hold = _ReplaceHold()


def repair_join_blocked_primary(log: Any, now: float | None = None) -> None:
    """#6325 — one tick of the repair for a replica Job that keeps the primary
    from coming back, with its journal.

    Run from the main loop, not from a heartbeat's answer: the database is
    down when this is needed, and the control plane answers no heartbeat then.
    Every control-plane member watches; only one acts.

    ``postgres_primary_blocked_by_join`` (warning) is logged once when the
    state is first seen, ``postgres_primary_blocked_repaired`` (warning) when
    the Job is deleted, ``postgres_half_made_claim_seen`` (info) once when a
    replica's claim is left with no Job, ``postgres_half_made_claim_deleted``
    (warning) when it is deleted, ``postgres_primary_blocked_held`` (info)
    once per reason either is left alone, and
    ``postgres_primary_blocked_check_failed`` (warning) once per failure."""
    global _blocking_join_deleted_at, _blocking_join_logged
    if (
        appliance_state.detect_deployment_kind() != "appliance"
        or not _is_control_plane_member()
    ):
        return
    node_name = os.environ.get("NODE_NAME", "").strip().lower()
    if not node_name:
        return
    from . import k8s_api  # noqa: PLC0415

    now = time.monotonic() if now is None else now
    result = k8s_api.repair_join_blocked_primary(
        _blocking_join,
        now=now,
        node_name=node_name,
        last_action=_blocking_join_deleted_at,
    )
    if result.deleted_job:
        log.warning(
            "supervisor.heartbeat.postgres_primary_blocked_repaired",
            job=result.deleted_job,
            primary=result.primary,
            join_pod=result.pod_state,
            seconds=result.seconds,
            reason=(
                "the primary had no pod and this unfinished replica Job kept the "
                "operator from creating one; no volume was touched"
            ),
        )
        _blocking_join_deleted_at = now
        _blocking_join_logged = ""
        return
    if result.deleted_claims:
        log.warning(
            "supervisor.heartbeat.postgres_half_made_claim_deleted",
            claims=result.deleted_claims,
            primary=result.primary,
            seconds=result.seconds,
            reason=(
                "a replica was never finished and no Job is left to finish it; the "
                "primary is Ready, so the operator builds the replica again"
            ),
        )
    if result.error:
        state = f"error: {result.error}"
        event, level = "postgres_primary_blocked_check_failed", log.warning
        fields: dict[str, Any] = {"error": result.error}
    elif result.deleted_claims:
        _blocking_join_logged = ""
        return
    elif result.held:
        state = f"held: {result.job or result.orphan}: {result.held}"
        event, level = "postgres_primary_blocked_held", log.info
        fields = {"job": result.job, "instance": result.orphan, "reason": result.held}
    elif result.job:
        state = f"seen: {result.job}"
        event, level = "postgres_primary_blocked_by_join", log.warning
        fields = {
            "job": result.job,
            "primary": result.primary,
            "join_pod": result.pod_state,
            "delete_after_seconds": k8s_api.BLOCKING_JOIN_AFTER_S,
        }
    elif result.orphan:
        state = f"orphan: {result.orphan}"
        event, level = "postgres_half_made_claim_seen", log.info
        fields = {
            "instance": result.orphan,
            "primary": result.primary,
            "delete_after_seconds": k8s_api.BLOCKING_JOIN_AFTER_S,
        }
    else:
        _blocking_join_logged = ""
        return
    if state != _blocking_join_logged:
        _blocking_join_logged = state
        level(f"supervisor.heartbeat.{event}", **fields)


def delete_claimless_replica_job(log: Any, now: float | None = None) -> None:
    """#6439: one tick of the repair for a replica Job left behind without its
    volume claim, with its journal. Run from the main loop beside
    :func:`repair_join_blocked_primary`; every control-plane member watches,
    only one acts.

    ``postgres_claimless_job_seen`` (info) is logged once when the state is
    first seen, ``postgres_claimless_job_deleted`` (warning) when the Job is
    deleted, ``postgres_claimless_job_held`` (info) once per reason it is left
    alone, and ``postgres_claimless_job_check_failed`` (warning) once per
    failure. ``postgres_finished_job_deleted`` (warning) names the finished
    Jobs without a claim that went, which need no wait."""
    global _claimless_job_logged
    if (
        appliance_state.detect_deployment_kind() != "appliance"
        or not _is_control_plane_member()
    ):
        return
    node_name = os.environ.get("NODE_NAME", "").strip().lower()
    if not node_name:
        return
    from . import k8s_api  # noqa: PLC0415

    result = k8s_api.delete_claimless_replica_job(
        _claimless_job,
        now=time.monotonic() if now is None else now,
        node_name=node_name,
    )
    if result.finished:
        log.warning(
            "supervisor.heartbeat.postgres_finished_job_deleted",
            jobs=result.finished,
            reason=(
                "the volume claim this replica Job had filled is gone; the operator "
                "would have taken the Job for the next copy and started the replica "
                "on an empty volume"
            ),
        )
    fields: dict[str, Any] = {"job": result.job, "claim": result.claim}
    if result.error:
        state = f"error: {result.error}"
        event, level = "check_failed", log.warning
        fields = {"error": result.error}
    elif result.deleted:
        state = ""  # a later Job of the same name is another one
        event, level = "deleted", log.warning
        fields |= {
            "join_pod": result.pod_state,
            "seconds": result.seconds,
            "reason": (
                "this unfinished replica Job waited for a volume claim that does not "
                "exist and kept the operator from building any other replica; no "
                "volume was touched"
            ),
        }
    elif result.held:
        state = f"held: {result.job}: {result.held}"
        event, level = "held", log.info
        fields["reason"] = result.held
    elif result.job:
        state = f"seen: {result.job}"
        event, level = "seen", log.info
        fields |= {
            "join_pod": result.pod_state,
            "delete_after_seconds": k8s_api.CLAIMLESS_JOB_AFTER_S,
        }
    else:
        _claimless_job_logged = ""
        return
    if result.deleted or state != _claimless_job_logged:
        _claimless_job_logged = state
        level(f"supervisor.heartbeat.postgres_claimless_job_{event}", **fields)


def _reclone_stuck_postgres(log: Any, now: float | None = None) -> k8s_api.PostgresReclone:
    """#2132 — one seed tick of the stuck-instance re-clone, with its journal.

    ``postgres_instance_looping`` (info) is logged once when an instance's
    log shows a never-heals loop that is still logging new lines on a later
    tick (``confirmed``). ``postgres_instance_stuck`` (warning) is logged once
    the same loop has held for ``STUCK_REPORT_AFTER_S`` across ticks, naming
    the loop, its slot on the primary and the manual fix, so a deployment
    whose supervisor cannot act (an older Role without ``pods/log``) still
    says what is wrong. A replica that logs a line or two while it joins, or
    a follower that logs a burst across a switchover, logs neither (#2765).
    ``postgres_instance_reclone_held`` (info) is logged once per reason when a
    due loop is NOT re-cloned because nothing proves it cannot recover.
    ``postgres_instance_stuck_clock_reset`` (info) is logged when a reported
    loop's clock restarts under a new primary. ``postgres_slot_state_unknown``
    (warning) is logged once per reason the primary's slot state could not
    be read or its TLS did not verify against the cluster CA (every loop is
    then held), and ``postgres_slot_state_read`` (info) once when a verified
    read succeeds again. ``postgres_instance_reclone``
    is logged when CNPG is asked to rebuild one; with ``history_fork`` (both
    switch points) when the proof was its timeline history (#7044)."""
    from . import k8s_api  # noqa: PLC0415

    result = k8s_api.reclone_stuck_postgres_instances(
        _stuck_postgres, now=time.monotonic() if now is None else now
    )
    if result.slot_state_error and result.slot_state_error not in _slot_state_logged:
        _slot_state_logged.discard("ok")
        _slot_state_logged.add(result.slot_state_error)
        log.warning(
            "supervisor.heartbeat.postgres_slot_state_unknown",
            reason=result.slot_state_error,
            effect="no instance is re-cloned while its slot state is unknown",
        )
    elif result.slot_state_read and "ok" not in _slot_state_logged:
        _slot_state_logged.clear()
        _slot_state_logged.add("ok")
        log.info(
            "supervisor.heartbeat.postgres_slot_state_read",
            tls="verified against the cluster CA",
            ca_configmap=k8s_api.cnpg_ca_configmap_name(),
        )
    for instance, reason in result.clock_reset.items():
        if instance in _stuck_postgres_reported:
            log.info(
                "supervisor.heartbeat.postgres_instance_stuck_clock_reset",
                instance=instance,
                reason=reason,
            )
            # Still looping under the new primary: it is reported as stuck
            # again once it has held STUCK_REPORT_AFTER_S under that one.
            _stuck_postgres_reported[instance] = "looping"
            _stuck_postgres_held.pop(instance, None)
    for instance, seen in result.stuck.items():
        if not seen.get("confirmed"):
            # Lines in the window but none new since the first tick: a burst
            # that has stopped (a follower across a switchover), not a loop.
            continue
        level = _stuck_postgres_reported.get(instance)
        if level is None:
            _stuck_postgres_reported[instance] = "looping"
            log.info(
                "supervisor.heartbeat.postgres_instance_looping",
                instance=instance,
                signature=seen["signature"],
                slot=seen.get("slot", "unknown"),
            )
        if (
            _stuck_postgres_reported[instance] != "stuck"
            and seen["seconds"] >= k8s_api.STUCK_REPORT_AFTER_S
        ):
            _stuck_postgres_reported[instance] = "stuck"
            slot = seen.get("slot", "unknown")
            log.warning(
                "supervisor.heartbeat.postgres_instance_stuck",
                instance=instance,
                signature=seen["signature"],
                slot=slot,
                looping_for_s=seen["seconds"],
                reclone_in_s=max(0, k8s_api.STUCK_INSTANCE_AFTER_S - seen["seconds"]),
                reclone_held=k8s_api.reclone_blocker(
                    seen["signature"],
                    _stuck_postgres[instance].evidence if instance in _stuck_postgres else set(),
                    slot,
                )
                or "",
                # The appliance's kubectl has no cnpg plugin (#7070).
                manual_fix=(
                    f"kubectl -n spatium delete pvc {instance} --wait=false; "
                    f"kubectl -n spatium delete pod {instance}"
                ),
            )
    for gone in set(_stuck_postgres_reported) - set(_stuck_postgres):
        _stuck_postgres_reported.pop(gone, None)
    for gone in set(_stuck_postgres_held) - set(_stuck_postgres):
        _stuck_postgres_held.pop(gone, None)
    for instance, reason in result.held.items():
        if _stuck_postgres_held.get(instance) != reason:
            _stuck_postgres_held[instance] = reason
            log.info(
                "supervisor.heartbeat.postgres_instance_reclone_held",
                instance=instance,
                signature=result.stuck.get(instance, {}).get("signature", ""),
                slot=result.stuck.get(instance, {}).get("slot", "unknown"),
                reason=reason,
            )
    for instance in result.marked:
        fork = result.history_forks.get(instance)
        log.warning(
            "supervisor.heartbeat.postgres_instance_reclone",
            instance=instance,
            annotation="alpha.cnpg.io/unrecoverable",
            **({"history_fork": fork} if fork else {}),
        )
    if result.deferred_reason and any(
        s.get("confirmed") and s["seconds"] >= k8s_api.STUCK_INSTANCE_AFTER_S
        for s in result.stuck.values()
    ):
        log.info(
            "supervisor.heartbeat.postgres_instance_reclone_deferred",
            reason=result.deferred_reason,
        )
    if result.error:
        log.warning("supervisor.heartbeat.postgres_instance_reclone_failed", error=result.error)
    return result


def _replace_names(body_out: dict[str, Any]) -> list[str]:
    """#1541 — the evictions that are dead-node Replaces, i.e. the ones that
    arm :class:`_ReplaceHold`. A backend that predates the split sends no
    ``replace_node_names`` (the key is absent, not empty): then every
    eviction counts, as it did before, because that backend never evicted a
    demoted node."""
    if "replace_node_names" in body_out and body_out["replace_node_names"] is not None:
        return [str(n) for n in body_out["replace_node_names"] if n]
    return [str(n) for n in (body_out.get("evict_node_names") or []) if n]


class _DemoteShrink:
    """#1541 — lets a demote's scale-down past CloudNativePG's readiness
    deferral (``patch_cnpg_instances(shrink_past_unready=True)``).

    A demote drops the committed count only when the leaving node reports
    ``left`` — after it has stopped k3s and reset — so by the time the seed
    is asked for the smaller size, the departed nodes' instances are unready
    and stay that way: ``readyInstances`` is below ``instances`` for good and
    the plain deferral would keep the old size forever, exactly like the
    replace hold did (the walk's finding 1). Armed on any tick whose
    heartbeat names a demote's eviction (``demote_evict_node_names``), and
    kept, past the eviction settling, until the Cluster's spec is at (or
    below) the committed count, or the count rises again (a promote: the
    shrink is no longer wanted). Module state, like :class:`_ReplaceHold`: a
    supervisor restart between the eviction settling and the scale-down
    landing forgets it — the plain deferral then holds the old size until an
    operator acts, which is the pre-#1541 behaviour, never a wrong one."""

    def __init__(self) -> None:
        self.armed = False
        self.cp_size = 0

    def allow(self, demote_names: Iterable[str], cp_size: int) -> bool:
        if any(n for n in demote_names):
            self.armed, self.cp_size = True, cp_size
            return True
        if not self.armed:
            return False
        if cp_size > self.cp_size:
            self.clear()
            return False
        self.cp_size = cp_size
        return True

    def settle(self, cp_size: int, spec_after: int | None) -> None:
        if self.armed and spec_after is not None and spec_after <= cp_size:
            self.clear()

    def clear(self) -> None:
        self.armed, self.cp_size = False, 0


_demote_shrink = _DemoteShrink()


class _LeaveSyncGate:
    """#1261 — a demoted member does not start leaving until the synchronous
    Postgres block no longer names it.

    The leave (``maybe_fire_cluster_leave``) stops this node's k3s, and
    CloudNativePG then moves the primary off it within seconds. If the block
    still reads ``ANY n (leavers…)`` when that happens, the new primary names
    standbys that no longer stream and every commit — sign-in, the seed's own
    heartbeat — waits on them until the seed's next heartbeat lowers the block,
    which the API cannot answer during the switchover. So the leaving member
    lowers it itself, through its own apiserver (the seed does the same patch;
    it is a merge patch, so both landing is a no-op), and only then fires the
    leave. Bounded: after ``MAX_HOLD_S`` the leave goes ahead regardless, so a
    webhook that refuses the patch cannot wedge a demote. A no-op when the
    setting is off, when the heartbeat names no shrink, or when the block
    already fits the target. Module state, like :class:`_DemoteShrink`: a
    restart forgets the clock, which only lengthens the bound."""

    MAX_HOLD_S = 90.0

    def __init__(self) -> None:
        self.since: float | None = None

    def clear(self) -> None:
        self.since = None

    def hold(self, body_out: dict[str, Any], log: Any, now: float | None = None) -> bool:
        """True when the leave must wait this tick."""
        from . import k8s_api  # noqa: PLC0415

        sync = body_out.get("desired_postgres_synchronous")
        cp_size = body_out.get("control_plane_size")
        target = body_out.get("control_plane_size_target")
        if (
            not (isinstance(sync, dict) and sync.get("enabled"))
            or not isinstance(cp_size, int)
            or not isinstance(target, int)
            or not 1 <= target < cp_size
        ):
            return False
        now = time.monotonic() if now is None else now
        if self.since is None:
            self.since = now
        _changed, err = k8s_api.lower_cnpg_synchronous_with_retry(target)
        if not err:
            return False
        if now - self.since >= self.MAX_HOLD_S:
            log.warning(
                "supervisor.heartbeat.cnpg_synchronous_leave_unheld",
                error=err,
                target=target,
                waited_s=round(now - self.since),
            )
            return False
        log.warning(
            "supervisor.heartbeat.cnpg_synchronous_leave_held",
            error=err,
            target=target,
        )
        return True


_leave_sync_gate = _LeaveSyncGate()


class _LeavePrimaryGate:
    """#5582: a demoted member does not start leaving until the Postgres primary
    runs on a node that stays (``k8s_api.cnpg_primary_must_move``).

    A demote cordons its nodes, and CloudNativePG's operator then moves the
    primary off them: a switchover of seconds. The demote also wakes the leaving
    members (#4539), and a leave stops its node's k3s within a second, which broke
    the switchover off half way. Seen on a demote to one node: the operator ran on
    a leaving node and went with it, so the old primary had stopped, nothing
    promoted another, and nobody could sign in for 110 s; and the operator ran on
    the node that stays, but spent a minute asking the instances that had gone
    before it labelled the new primary for the ``-rw`` Service (85 s). Every
    leaving member waits for that reason, not only the one with the primary.

    It looks once a second, for up to ``TICK_WAIT_S`` within one tick (the next
    heartbeat may be held for its whole interval), and goes on with the next.
    Bounded: ``MAX_HOLD_S`` after this leave was first held, by the synchronous
    gate or by this one, it goes ahead regardless, so a primary that cannot move
    and an apiserver that does not answer cannot wedge a demote. Nothing is
    written (#1005). Module state, like the gate above."""

    MAX_HOLD_S = 90.0
    TICK_WAIT_S = 20.0
    POLL_S = 1.0

    def __init__(
        self,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._clock, self._sleep = clock, sleep
        self.clear()

    def clear(self) -> None:
        self.since: float | None = None
        self.given_up = False

    def hold(self, log: Any, since: float | None = None) -> bool:
        """True when the leave must wait this tick. ``since`` is when the
        synchronous gate first saw this leave, if it did."""
        from . import k8s_api  # noqa: PLC0415

        if self.given_up:
            return False
        node_name = os.environ.get("NODE_NAME") or os.environ.get("APPLIANCE_HOSTNAME") or ""
        tick_ends = self._clock() + self.TICK_WAIT_S
        while reason := k8s_api.cnpg_primary_must_move(node_name):
            now = self._clock()
            if self.since is None:
                self.since = now if since is None else since
                log.info("supervisor.heartbeat.primary_leave_held", reason=reason)
            if now - self.since >= self.MAX_HOLD_S:
                self.given_up = True
                log.warning(
                    "supervisor.heartbeat.primary_leave_unheld",
                    reason=reason,
                    waited_s=round(now - self.since),
                )
                return False
            if now >= tick_ends:
                return True
            self._sleep(self.POLL_S)
        return False


_leave_primary_gate = _LeavePrimaryGate()


#: #6252 — how long the pass that is handed a promote waits for the host to
#: load the firewall before it leaves the join to a later heartbeat. The runner
#: takes a few seconds on a busy host, and the next heartbeat can be 30 s away.
FIREWALL_JOIN_PASS_WAIT_S = 15.0
_FIREWALL_JOIN_POLL_S = 0.5
#: #6252 — after this long without that ruleset the node reports why it has not
#: joined. The join stays held.
FIREWALL_JOIN_REPORT_AFTER_S = 300.0


def _firewall_in_force(body_hash: str) -> bool:
    """Whether the host runner's last load was this drop-in, and it went well."""
    return appliance_state.read_firewall_applied_hash() == body_hash and (
        appliance_state.read_firewall_applied_status() in (None, "ok")
    )


class _JoinFirewallGate:
    """#6252 — keeps a promoted node's join until the host has loaded the
    firewall that opens 2379/2380 to its peers.

    The join stops k3s, and with it this pod. A ruleset not loaded by then is
    never loaded: the seed adds the node to etcd, cannot reach it, the join
    times out after 15 minutes and leaves the learner behind. So the wait has
    no limit that fires the join anyway: joining over a closed firewall cannot
    succeed. Past ``FIREWALL_JOIN_REPORT_AFTER_S`` ``reason`` is set, and the
    heartbeat reports it as a failed join; nothing on the node has changed.
    """

    def __init__(self) -> None:
        self.clear()

    def clear(self) -> None:
        self.since: float | None = None
        self.transition_id: str | None = None
        self.reason: str | None = None

    def hold(self, body_hash: str | None, transition_id: str | None, log: Any) -> bool:
        """True while the join must not start. ``body_hash`` is the drop-in
        this heartbeat wants in force; None when there is no peer to open the
        ports to (no peers sent, or an old control plane), which holds nothing.
        "" when there are peers but no body this node will load (the renderer
        refused it), which no applied hash ever matches."""
        if body_hash is None:
            self.clear()
            return False
        if transition_id != self.transition_id:
            self.clear()
            self.transition_id = transition_id
        started = time.monotonic()
        # Only the first pass waits; later ones look once.
        deadline = started + (FIREWALL_JOIN_PASS_WAIT_S if self.since is None else 0.0)
        while not _firewall_in_force(body_hash):
            if time.monotonic() >= deadline:
                break
            time.sleep(_FIREWALL_JOIN_POLL_S)
        else:
            if self.since is not None:
                log.info(
                    "supervisor.cluster_join.firewall_in_force",
                    waited_seconds=int(time.monotonic() - self.since),
                )
            self.clear()
            return False
        if self.since is None:
            self.since = started
        waited = time.monotonic() - self.since
        status = appliance_state.read_firewall_applied_status()
        overdue = waited >= FIREWALL_JOIN_REPORT_AFTER_S
        if overdue:
            # An "ok" here is the verdict on an earlier ruleset, not this one.
            last = "ok, for an earlier ruleset" if status == "ok" else status or "none"
            self.reason = (
                "the join has not started: the firewall ruleset that opens the etcd "
                f"ports to the cluster is not applied after {int(waited // 60)} minutes "
                f"(last firewall status: {last}); see "
                "journalctl -u spatium-firewall-reload on this node"
            )
        (log.error if overdue else log.warning)(
            "supervisor.cluster_join.held_for_firewall",
            waited_seconds=int(waited),
            firewall_status=status,
            body_hash=body_hash[:12],
        )
        return True


_join_firewall_gate = _JoinFirewallGate()


def _release_size(cp_size: int, hold: str, cnpg_instances: int) -> int:
    """#1313 — the control-plane size the spatium-control release renders.

    ``cp_size``, except while #1059's hold is armed (``hold`` is its reason):
    then the size the CNPG Cluster is held at (``cnpg_instances``, the count
    ``patch_cnpg_instances`` left on it), never below ``cp_size``. A replace
    is never a scale-down by intent (see :class:`_ReplaceHold`), so it must
    not re-size the release either. Re-sizing it to the short count changed
    every pod template that carries ``REDIS_URL`` (api, worker, beat: it lists
    one sentinel per replica) and cut the api from 3 replicas to 2 on the
    eviction tick, before the dead node's pods were gone. They can still read
    Ready then: a replace soon after the death deletes the Node before the
    node controller marks it NotReady, and PodGC removes its pods about a
    minute later. So the Deployment counted the dead replica as available
    and retired both live ones, and the api answered nothing for a minute.
    The promote then rolled everything back to 3. Held, a replace renders
    nothing new; the dead node's replicas wait Pending for the replacement,
    as its CNPG instance does."""
    if hold:
        return max(cp_size, cnpg_instances)
    return cp_size


def _carry_stranded(previous: set[str], evicted_now: list[str], outcome) -> set[str]:
    """PURE — what the next tick must force: after a clean sweep, exactly
    what it left owed; after a failed one (kubeapi error), everything that
    was owed plus this tick's evictions, so an outage never drops a node."""
    if outcome.error is not None:
        return set(previous) | {str(n) for n in evicted_now}
    return set(outcome.pending_nodes)


def _late_nodes(names: set[str], log: structlog.stdlib.BoundLogger) -> list[str]:
    """#6703: which of these replaced nodes, all without an etcd member, are in the
    list of k8s Nodes. No read while there is none to look for."""
    if not names:
        return []
    from . import k8s_api  # noqa: PLC0415

    listed, error = k8s_api.cluster_node_names()
    if listed is None:
        log.warning("supervisor.heartbeat.late_node_check_failed", error=error)
        return []
    late = sorted(k8s_api._k3s_node_names(names) & set(listed))
    for name in late:
        log.warning(
            "supervisor.heartbeat.late_node",
            node=name,
            reason="it registered again after the Replace, and etcd has no member for it",
        )
    return late


_KEY_HISTORY_PRUNE_INTERVAL_S = 600.0
_last_key_history_prune_at: float | None = None


def _prune_literal_agent_key_history(log: structlog.stdlib.BoundLogger) -> None:
    """Drop rollout history (old ReplicaSets, ControllerRevisions) that still
    holds an agent key as a literal env value, after the upgrade that moved
    the keys into Secrets. At most every ten minutes, so a rollout that
    finishes after the upgrade is still caught; quiet when nothing is left.
    Logs kind, name and env names, never a value."""
    global _last_key_history_prune_at
    now = time.monotonic()
    if (
        _last_key_history_prune_at is not None
        and now - _last_key_history_prune_at < _KEY_HISTORY_PRUNE_INTERVAL_S
    ):
        return
    _last_key_history_prune_at = now
    from . import k8s_api  # noqa: PLC0415

    deleted, err = k8s_api.prune_literal_agent_key_history()
    for kind, name, envs in deleted:
        log.info(
            "supervisor.heartbeat.agent_key_history_pruned",
            kind=kind,
            name=name,
            env=envs,
        )
    if err:
        log.warning("supervisor.heartbeat.agent_key_history_prune_failed", error=err)


def _reclaim_stranded_redis(evicted_now: list[str], log: structlog.stdlib.BoundLogger) -> None:
    """#590 / #2404: one seed tick of the Redis reclaim.

    The names evicted this tick go in as authoritative, and any a failed
    sweep left owed go in apart, to be freed only while the Node list still
    lacks them (review of #2433); on any other tick the sweep looks for a
    claim pinned to a node that is no longer a Node
    (``k8s_api.reclaim_stranded_redis_storage``). A claim is logged as
    reclaimed once, on the tick its DELETE lands; a failure is logged once
    per kind (the request and its status, never the answer's body), until a
    sweep comes back clean."""
    from . import k8s_api  # noqa: PLC0415

    out = k8s_api.reclaim_stranded_redis_storage(
        evicted_now, owed_nodes=set(_redis_stranded_pending)
    )
    # Mutated in place, like _stranded_pending. As _carry_stranded does for
    # Postgres: a failed sweep keeps everything owed plus this tick's
    # evictions; a clean one owes nothing (a Redis claim is never deferred).
    if out.error is None:
        _redis_stranded_pending.clear()
        _redis_failures_logged.clear()
    else:
        _redis_stranded_pending.update(str(n) for n in evicted_now)
    if out.reclaimed:
        log.info(
            "supervisor.heartbeat.redis_storage_reclaimed",
            pvcs=out.reclaimed,
            nodes=out.nodes,
            evicted=list(evicted_now),
            # which read decided each claim was stranded: the PV's node
            # affinity ("pv") or the selected-node annotation ("annotation",
            # only when the PV is gone)
            affinity_source=dict(out.sources),
        )
    # Review of #2433: keyed on the kind, not the error text, which quotes the
    # answer's body; an error that quotes none is its own kind.
    kind = out.error_kind or out.error
    if kind is not None and kind not in _redis_failures_logged:
        if len(_redis_failures_logged) >= _REDIS_FAILURE_KINDS_KEPT:
            _redis_failures_logged.clear()
        _redis_failures_logged.add(kind)
        log.warning(
            "supervisor.heartbeat.redis_storage_reclaim_failed",
            error=out.error,
            # what this line stands for until a sweep comes back clean
            kind=kind,
            owed=sorted(_redis_stranded_pending),
        )


def _watchdog_check_due() -> bool:
    """First call always returns True (forces a probe within the
    first watchdog cadence after startup); subsequent calls gate on
    monotonic elapsed.

    ``_last_watchdog_at == 0.0`` means "never ran / invalidated" and is due
    at once. It used to be compared like a timestamp, but ``time.monotonic()``
    counts from boot, so within the first ``_WATCHDOG_INTERVAL_S`` of host
    uptime neither the first probe nor the invalidation after a role apply
    (#2808's first approved heartbeat) was due until 5 min after boot."""
    if _last_watchdog_at == 0.0:
        return True
    unsettled = any(
        isinstance(e, dict) and e.get("status") in ("missing", "starting")
        for e in _cached_role_health.values()
    )
    interval = _WATCHDOG_RECHECK_S if unsettled else _WATCHDOG_INTERVAL_S
    return time.monotonic() - _last_watchdog_at >= interval


# Phase 9 rewrite — the pre-Phase-9 drift detector (live nft -j
# parse + missing-port diff) ran from inside the supervisor pod
# where nft can't actually read the host's ruleset, so it was
# always force-re-applying. The new trigger-file shape inverts the
# responsibility: the host runner is the source of truth (writes
# the applied-hash sidecar), the supervisor compares the rendered
# body's hash to the sidecar each tick. Operator's manual nft
# edits → host runner doesn't write a new sidecar → mismatch on
# next supervisor tick → trigger fires → canonical state restored.
# The drift-port-list helpers from the in-pod era are gone.


def _maybe_apply_firewall(
    role_assignment: dict[str, Any] | None,
    log: structlog.stdlib.BoundLogger,
    cluster_peer_cidrs: list[Any] | None = None,
    *,
    pod_cidrs: list[Any] | None = None,
    service_cidrs: list[Any] | None = None,
    cp_member_count: int = 1,
    vip_configured: bool = False,
    web_ui_allowed_cidrs: list[Any] | None = None,
    ssh_scope_cidrs: list[Any] | None = None,
    keep_refusal: bool = False,
) -> str | None:
    """Render the firewall drop-in + write a trigger file the host
    runner picks up.

    Returns the sha256 of the body this node should be running, or None when
    there is none (off-appliance, or the body was refused).

    Phase 9 rewrite (#183): the pre-Phase-9 path tried to write
    /etc/nftables.d/spatium-role.nft directly and call ``nft -f
    /etc/nftables.conf`` from inside the supervisor pod. Neither
    worked — the pod's /etc is its own mount namespace (writes don't
    reach the host) and /etc/nftables.conf doesn't exist in the
    pod fs. Every heartbeat logged ``firewall.reload_failed``.

    New shape: render the body + write
    /var/lib/spatiumddi-host/release-state/firewall-pending as
    ``<sha256>\\n<body>``. The host-side spatium-firewall-reload.path
    unit watches that path, fires the matching .service, and the
    runner (``/usr/local/bin/spatium-firewall-reload``) does the
    actual nft validate + apply. Same trigger-file shape as
    spatium-snmp-reload / spatium-chrony-reload.

    Short-circuits on unchanged body — the host runner writes the
    applied-hash sidecar after a successful apply; we read that
    on every tick and skip the write when the rendered body's hash
    matches the last-applied hash. Operator's manual nft edits
    out-of-band → hash mismatches on next render → trigger fires →
    canonical state restored.

    ``keep_refusal`` (#5481): the caller is rendering in-pod BECAUSE the
    server's body was refused. The in-pod body being safe says nothing about
    the server's, so the control-plane refusal marker must outlive this call;
    only the server body being accepted clears it.
    """
    if appliance_state.detect_deployment_kind() != "appliance":
        return None

    # #285 Phase 5 — warn-only etcd/peer-drift cross-check. Throttled +
    # best-effort + run BEFORE the unchanged-body short-circuit, so a
    # membership change the peer set hasn't caught up to is surfaced even when
    # the local render is stable. Seed-only in practice — a non-seed node's
    # kubeapi read fails and the helper returns None (no-op).
    #
    # Deliberately keyed off the CONTROL PLANE's peer set, before any #593
    # recovery below replaces it. Recovery derives its peers FROM live
    # membership, so drift-checking the recovered set against that same
    # membership can only ever report "no drift" — blinding the diagnostic
    # exactly when the row/reality divergence it exists to surface is happening.
    global _last_peer_drift_at
    if (
        cluster_peer_cidrs
        and time.monotonic() - _last_peer_drift_at >= _PEER_DRIFT_INTERVAL_S
    ):
        _last_peer_drift_at = time.monotonic()
        try:
            firewall_peer_audit.warn_on_peer_drift(
                [str(c) for c in cluster_peer_cidrs],
                appliance_state.read_node_ips() or [],
            )
        except Exception as exc:  # noqa: BLE001 — warn-only, never break apply
            log.debug("supervisor.firewall.peer_drift_check_failed", error=str(exc))

    profile: FirewallProfile = render_drop_in(
        role_assignment,
        cluster_peer_cidrs,
        pod_cidrs=pod_cidrs,
        service_cidrs=service_cidrs,
        cp_member_count=cp_member_count,
        vip_configured=vip_configured,
        web_ui_allowed_cidrs=web_ui_allowed_cidrs,
        ssh_scope_cidrs=ssh_scope_cidrs,
    )
    body = profile.body

    # ── #593 — never render a body that firewalls this node out of raft ──
    #
    # Membership is probed ONLY when the body does not open 2380, 6443 and
    # 10250 to the peers the control plane shipped (#5481). A healthy
    # control-plane node's body always does, so it never touches the kube API
    # here; a node whose body does not pays exactly one 2s-bounded GET per
    # heartbeat, which is the price of never trusting a stale "not a member".
    if not firewall_peer_audit.body_is_structurally_safe(body, cluster_peer_cidrs):
        is_etcd_member = firewall_peer_audit.local_node_is_etcd_member()

        # The live peer set, read once and shared by both defences below.
        # None = membership unreadable; [] = readable and this node is the
        # cluster's ONLY member — a fresh single-node seed, whose correct
        # body legitimately has no peer rule (refusing that pinned every
        # fresh seed on the k3s-bootstrap firewall forever; found live on
        # ddi-pg dev rigs 2026-07-10).
        live_peers = None
        if is_etcd_member is True:
            live_peers = firewall_peer_audit.observed_peer_cidrs(
                appliance_state.read_node_ips() or []
            )

        # Defence 1 — the row gave us no peers, but k3s says we ARE a member.
        # Re-derive the peer set from live membership and re-render.
        if is_etcd_member is True and not cluster_peer_cidrs and live_peers:
            log.warning(
                "supervisor.firewall.peer_cidrs_recovered",
                reason="control plane sent no peers but this node is a live etcd member",
                peers=live_peers,
            )
            profile = render_drop_in(
                role_assignment,
                live_peers,
                pod_cidrs=pod_cidrs,
                service_cidrs=service_cidrs,
                cp_member_count=cp_member_count,
                vip_configured=vip_configured,
                web_ui_allowed_cidrs=web_ui_allowed_cidrs,
                ssh_scope_cidrs=ssh_scope_cidrs,
            )
            body = profile.body

        # Defence 2 — refuse rather than partition, but only when the danger
        # can exist: membership unreadable (can't prove safety), or live
        # peers present while the body still has no rule. A stale peer rule
        # only over-permits to real cluster members, while a wrongly-applied
        # body drops a voting member out of raft. Non-negotiable #5. A
        # readable sole member ([]) falls through and applies.
        if firewall_peer_audit.would_self_partition(
            body, is_etcd_member=is_etcd_member, live_peers=live_peers
        ):
            reason = (
                "rendered drop-in does not open 2380, 6443 and 10250 to every live "
                "peer but this node is a live etcd member; keeping the last-good ruleset"
            )
            log.error(
                "supervisor.firewall.refused_self_partition",
                profile=profile.name,
                reason=reason,
            )
            appliance_state.record_firewall_refusal("in-pod", reason)
            return None

    body_hash = hashlib.sha256(body.encode("utf-8")).hexdigest()

    # Read the applied-hash sidecar the host runner writes. Matching
    # = already applied; we leave the trigger file alone so the
    # .path unit doesn't fire pointlessly. Missing or mismatching =
    # re-write the trigger.
    try:
        applied_hash = _NFT_APPLIED_HASH_PATH.read_text(encoding="utf-8").strip()
    except OSError:
        applied_hash = ""

    if applied_hash == body_hash:
        if not keep_refusal:
            appliance_state.clear_firewall_refusal()
        # #5533 — already applied, but the runner's last verdict may be a stale
        # error from a since-removed bad line; re-fire once to clear it.
        if appliance_state.refire_firewall_if_status_stale(
            _NFT_TRIGGER_PATH, body_hash, body
        ):
            log.info(
                "supervisor.firewall.trigger_refired_stale_status",
                profile=profile.name,
                body_hash=body_hash[:12],
            )
        else:
            # #6298 — nothing to write over one an earlier boot left.
            appliance_state.drop_leftover_trigger(_NFT_TRIGGER_PATH)
        return body_hash

    try:
        _NFT_TRIGGER_PATH.parent.mkdir(parents=True, exist_ok=True)
        tmp = _NFT_TRIGGER_PATH.with_suffix(".new")
        tmp.write_text(f"{body_hash}\n{body}", encoding="utf-8")
        # Atomic rename — the .path unit watches PathChanged which
        # fires on close-after-write of the final path, so the
        # rename ensures the runner sees a complete trigger file
        # rather than a half-written one.
        tmp.replace(_NFT_TRIGGER_PATH)
        appliance_state.record_trigger_boot(_NFT_TRIGGER_PATH)
        # #593 — a body we were willing to write is, by construction, one that
        # doesn't partition us. Drop any refusal marker so a healed node stops
        # reporting a divergence it no longer has, unless the server's body is
        # what was refused (#5481): that marker clears when the server body does.
        if not keep_refusal:
            appliance_state.clear_firewall_refusal()
        log.info(
            "supervisor.firewall.trigger_written",
            profile=profile.name,
            body_hash=body_hash[:12],
            roles=role_assignment.get("roles") if role_assignment else [],
        )
    except OSError as exc:
        log.warning("supervisor.firewall.trigger_write_failed", error=str(exc))
    return body_hash


def _dispatch_firewall(
    fw_settings: object,
    role_assignment: dict[str, Any] | None,
    log: structlog.stdlib.BoundLogger,
    cluster_peer_cidrs: list[Any] | None = None,
    *,
    pod_cidrs: list[Any] | None = None,
    service_cidrs: list[Any] | None = None,
    cp_member_count: int = 1,
    vip_configured: bool = False,
    web_ui_allowed_cidrs: list[Any] | None = None,
    ssh_scope_cidrs: list[Any] | None = None,
) -> str | None:
    """#285 Phase 2a bundle-first / renderer-fallback dispatch, one tick.

    Returns the sha256 of the drop-in this node should be running, or None
    when there is none; the join waits for it (#6252).

    Extracted from ``heartbeat_once`` (#2774) so the guard and its fallback are
    tested as the single decision they are: a refused server body must still
    leave the node converging on the in-pod render.
    """
    use_bundle = _server_firewall_body_is_usable(
        fw_settings, log, cluster_peer_cidrs=cluster_peer_cidrs
    )

    if use_bundle:
        if appliance_state.maybe_fire_firewall_reload(fw_settings):
            log.info(
                "supervisor.heartbeat.firewall_trigger_fired", source="control-plane"
            )
        return str(fw_settings["config_hash"])  # type: ignore[index]
    else:
        # #5481 — a server body that was refused (as opposed to none offered)
        # must stay recorded while the in-pod fallback applies, or the Fleet
        # banner never sees it. ``_server_firewall_body_is_usable`` has already
        # cleared or recorded the marker for this tick.
        server_refused = isinstance(fw_settings, dict) and bool(fw_settings.get("config_hash"))
        # #5 fallback — control plane too old to render, firewall_enabled
        # still off, or its body refused by the #593 guard; render in-pod from
        # the same derived inputs. The in-pod render carries NO fleet-policy
        # rules (those are server-only), so a refusal costs enforcement on this
        # node until the server body is acceptable — which is why the guard
        # must refuse only a body that would really partition (#2774).
        #
        # #285 Phase 6 — this branch now fires UNCONDITIONALLY (it used to gate
        # on ``cfg.in_pod_firewall_enabled or cluster_peer_cidrs or fw_pod_cidrs``).
        # The base /etc/nftables.conf no longer opens the Web UI (80/443); the
        # rendered drop-in is now the SOLE source of that accept, so it must be
        # present on EVERY appliance node — including idle / non-CP nodes that
        # carry no roles, no peers and no pods. ``_maybe_apply_firewall`` already
        # self-gates on ``detect_deployment_kind() == "appliance"`` and the host
        # runner short-circuits on an unchanged body hash, so an unconditional
        # call is cheap + idempotent. SSH/22 is opened by the baked sentinel
        # 00-spatium-ssh.nft (#1009 — it used to be in the base conf), which is
        # a separate file the glob pulls in, so even a total drop-in failure
        # still leaves the node SSH-recoverable.
        return _maybe_apply_firewall(
            role_assignment,
            log,
            cluster_peer_cidrs,
            pod_cidrs=pod_cidrs,
            service_cidrs=service_cidrs,
            cp_member_count=cp_member_count,
            vip_configured=vip_configured,
            web_ui_allowed_cidrs=web_ui_allowed_cidrs,
            ssh_scope_cidrs=ssh_scope_cidrs,
            keep_refusal=server_refused,
        )


def _server_firewall_body_is_usable(
    fw_settings: object,
    log: structlog.stdlib.BoundLogger,
    *,
    cluster_peer_cidrs: list[Any] | None = None,
) -> bool:
    """#285 Phase 2a bundle-first dispatch, with the #593 guard (#5).

    False means "don't pipe the server's body" — either because the control
    plane has no firewall authority (old control plane, or ``firewall_enabled``
    off), or because that body would firewall this node out of its own cluster.

    The distinction that matters: a refusal must fall through to the IN-POD
    renderer, not merely skip the write. The server renders from the appliance
    ROW, so a stale row ships the same peer-less body on every tick, forever;
    and since #285 Phase 1b removed the LAN-wide accept from the base config,
    a node that joined while its row was already wrong has no last-good ruleset
    to fall back on. The in-pod path can re-derive the peer set from live
    membership and produce a body that keeps this node in raft.

    The structural test runs first, so a body that opens 2380, 6443 and 10250
    to every peer the control plane shipped — every healthy control-plane
    node — costs no apiserver read. #5481: a body that opens the ports but not
    to those peers (builtin rule 10 disabled, a ``firewall_extra`` line for one
    address) is no longer waved through; it is judged against the live peers.

    #2774 — the decision is the SAME predicate the in-pod path uses
    (``would_self_partition`` over the live peer set), so the two paths cannot
    disagree about a node. A readable sole etcd member (a one-node install) has
    no raft peer to be cut off from, so the server's correct body has no peer
    rule and must be used: refusing it sent every one-node install down the
    in-pod renderer, which carries no fleet-policy rules, so an enforced fleet
    rule never reached the host and the Firewall view reported drift forever.
    The in-pod path got this exemption in #610; this path never did.
    """
    if not isinstance(fw_settings, dict) or not fw_settings.get("config_hash"):
        return False

    conf = str(fw_settings.get("firewall_conf") or "")
    if firewall_peer_audit.body_is_structurally_safe(conf, cluster_peer_cidrs):
        # A body we are willing to pipe is, by construction, one that keeps
        # this node in raft — drop any earlier refusal marker, or a node that
        # healed keeps reporting a divergence it no longer has. The in-pod
        # path clears it the same way when it writes.
        appliance_state.clear_firewall_refusal()
        return True

    is_etcd_member = firewall_peer_audit.local_node_is_etcd_member()
    live_peers = None
    if is_etcd_member is True:
        live_peers = firewall_peer_audit.observed_peer_cidrs(
            appliance_state.read_node_ips() or []
        )
    if not firewall_peer_audit.would_self_partition(
        conf, is_etcd_member=is_etcd_member, live_peers=live_peers
    ):
        appliance_state.clear_firewall_refusal()
        return True

    reason = (
        "server-rendered drop-in does not open 2380, 6443 and 10250 to every live "
        "peer but this node is a live etcd member; re-deriving peers locally"
    )
    log.error(
        "supervisor.firewall.refused_self_partition",
        source="control-plane",
        reason=reason,
    )
    appliance_state.record_firewall_refusal("control-plane", reason)
    return False


def _strip_nul(value: Any, path: str, hits: list[str]) -> Any:
    """A copy of ``value`` with U+0000 removed from every string (keys
    included); the dotted path of each value that carried one is appended
    to ``hits`` (#1747)."""
    if isinstance(value, str):
        if "\x00" in value:
            hits.append(path or "<body>")
            return value.replace("\x00", "")
        return value
    if isinstance(value, dict):
        return {
            _strip_nul(k, path, hits): _strip_nul(v, f"{path}.{k}" if path else str(k), hits)
            for k, v in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [_strip_nul(v, f"{path}[{i}]", hits) for i, v in enumerate(value)]
    return value


#: #1805 — the first re-send after a heartbeat that never reached the control
#: plane, doubled for each further one in a row up to the interval. A node
#: loss makes such failures for a few seconds to a minute: a lookup routed to
#: the lost node's DNS, a connection to its api pod, the api Service empty while
#: the api waits for Redis. Each used to cost the whole interval (30 s) on top,
#: so two in a row put a healthy node's heartbeat past the 90 s after which
#: the demote guard and every other reader call it unhealthy.
FAILED_RETRY_FIRST_S = 5.0


def next_heartbeat_delay(
    held: bool | None,
    consecutive_failures: int,
    interval_s: float,
    rearm_floor_s: float,
) -> float:
    """Seconds to wait before the next heartbeat.

    ``held`` is what ``heartbeat_once`` returned. A held heartbeat already
    paced the loop server-side, so the next goes after ``rearm_floor_s``. One
    answered without a hold (an old control plane) waits the interval. One that
    never reached the control plane (``None``) is re-sent after
    ``FAILED_RETRY_FIRST_S``, doubled for each further failure in a row
    (``consecutive_failures`` counts this one), never beyond the interval.
    """
    if held is None:
        step = FAILED_RETRY_FIRST_S * (2 ** max(0, consecutive_failures - 1))
        return min(float(interval_s), step)
    return rearm_floor_s if held else float(interval_s)


#: #3020 — how long a heartbeat waits for its kube API housekeeping (the seed's
#: control-plane block, and the role lifecycle on every node) before the loop
#: sends the next heartbeat without it. A healthy tick's work takes about 1.5 s,
#: so in steady state the wait never expires and nothing changes. Through a node
#: loss it did not: every kube API call opens a new connection to the
#: kubernetes Service, one that went to the lost node's apiserver waited out its
#: 10 s timeout, and the #2132 reclone check's read of the lost node's pod log
#: did on every tick. The work took 20 to 30 s, the next heartbeat waited for all
#: of it, and the seed's heartbeat landed 92 s apart.
HOUSEKEEPING_WAIT_S = 5.0


class _Housekeeper:
    """#3020 — runs a heartbeat's kube API housekeeping on one worker thread.

    ``run`` hands the work over and waits for it at most ``wait_s``. Work that
    finishes inside the wait is today's inline call: it is done, in the same
    order, before the heartbeat returns. Work that does not keeps running on the
    worker while the loop sends the next heartbeat. A heartbeat answered
    meanwhile queues its own work behind it, and only the newest waits: every
    input is desired state the control plane sends again on each heartbeat. One
    job runs at a time, so the housekeeping never overlaps itself."""

    def __init__(self) -> None:
        self._cond = threading.Condition()
        self._pending: tuple[Callable[[], None], float, Any] | None = None
        self._pending_seq = 0
        self._done_seq = 0
        # #3735 — the seqs whose run() gave up waiting. The worker logs
        # housekeeping_done for exactly those jobs, decided under the lock, so
        # the line no longer depends on two clocks agreeing about a near-tie.
        self._deferred: set[int] = set()
        self._running = False
        self._thread: threading.Thread | None = None

    def busy(self) -> bool:
        """True while work runs or waits to run."""
        with self._cond:
            return self._running or self._pending is not None

    def run(self, job: Callable[[], None], wait_s: float, log: Any) -> bool:
        """Queue ``job`` and wait for it at most ``wait_s``. True when it (or
        newer work queued over it) finished inside the wait."""
        started = time.monotonic()
        with self._cond:
            behind = self._running
            if self._pending is not None:
                log.info("supervisor.heartbeat.housekeeping_superseded")
            self._pending_seq += 1
            seq = self._pending_seq
            self._pending = (job, wait_s, log)
            if self._thread is None or not self._thread.is_alive():
                self._thread = threading.Thread(
                    target=self._work, name="spatium-housekeeping", daemon=True
                )
                self._thread.start()
            self._cond.notify_all()
            while self._done_seq < seq:
                left = started + wait_s - time.monotonic()
                if left <= 0:
                    self._deferred.add(seq)
                    log.info(
                        "supervisor.heartbeat.housekeeping_deferred",
                        waited_s=round(time.monotonic() - started, 1),
                        behind_running_work=behind,
                    )
                    return False
                self._cond.wait(left)
        return True

    def drain(self, timeout_s: float) -> bool:
        """Wait at most ``timeout_s`` for queued and running work (shutdown)."""
        deadline = time.monotonic() + timeout_s
        with self._cond:
            while self._running or self._pending is not None:
                left = deadline - time.monotonic()
                if left <= 0:
                    return False
                self._cond.wait(left)
        return True

    def _work(self) -> None:
        while True:
            with self._cond:
                while self._pending is None:
                    self._cond.wait()
                (job, _wait_s, log), seq = self._pending, self._pending_seq
                self._pending = None
                self._running = True
            started = time.monotonic()
            try:
                job()
            except Exception as exc:  # noqa: BLE001 — the worker outlives any one job
                log.warning("supervisor.heartbeat.housekeeping_crashed", error=str(exc))
            finally:
                took = time.monotonic() - started
                with self._cond:
                    # #3735 — log the job a run() deferred, and do it before
                    # publishing completion: drain() may return the moment
                    # notify_all() fires.
                    if seq in self._deferred:
                        log.info(
                            "supervisor.heartbeat.housekeeping_done",
                            elapsed_s=round(took, 1),
                        )
                    # A superseded job never runs; forget its seq with this one.
                    self._deferred = {s for s in self._deferred if s > seq}
                    self._running = False
                    self._done_seq = seq
                    self._cond.notify_all()


_housekeeper = _Housekeeper()


def drain_housekeeping(timeout_s: float) -> bool:
    """#3020 — at shutdown, let housekeeping still running finish (bounded)."""
    return _housekeeper.drain(timeout_s)



# #2798 — how the control plane says "this appliance is revoked" on a
# heartbeat: a 403 carrying this header (``revoked`` for a revoked row,
# ``unknown`` when no row accepts the credential). Mirrors
# ``REVOCATION_HEADER`` in ``backend/app/api/v1/appliance/supervisor.py``.
REVOCATION_HEADER = "X-Spatium-Revocation"
# #5175 — a 403 whose certificate has expired and whose session token did not
# verify either (with a valid token the control plane renews the cert on the
# heartbeat instead). Not a revocation (no strike): the node keeps serving, and
# the operator is told in the log what to do.
CERT_ERROR_HEADER = "X-Spatium-Cert-Error"
CERT_EXPIRED_CODE = "supervisor_cert_expired"
# The 403 details a control plane from before the header answered for the
# same two refusals. Recognised so a supervisor upgraded ahead of its
# control plane still stops when it is revoked or deleted.
_LEGACY_REVOCATION_DETAILS = (
    ("Appliance has been revoked.", "revoked"),
    ("Invalid appliance or session.", "unknown"),
)


def _refusal_detail(resp: httpx.Response) -> str | None:
    try:
        detail = resp.json().get("detail")
    except (ValueError, AttributeError):
        return None
    return detail if isinstance(detail, str) else None


def _cert_expired(resp: httpx.Response) -> bool:
    """True when the control plane refused with the expired-certificate code
    (#5175): the header, or the code leading the detail."""
    if resp.headers.get(CERT_ERROR_HEADER, "").strip().lower() == CERT_EXPIRED_CODE:
        return True
    return (_refusal_detail(resp) or "").startswith(CERT_EXPIRED_CODE)


def revocation_reason(resp: httpx.Response) -> str | None:
    """The revocation the control plane stated on this heartbeat response,
    or None when it stated none (#2798).

    Only a 403 can be one: the marked 403 from a current control plane, or
    one of the two legacy 403 details. A 404 never is — it said "registration
    is switched off" on older control planes and says "nothing is mounted
    here" behind a proxy, and reading it as a revocation took DNS and DHCP
    down on every appliance when pairing was switched off."""
    if resp.status_code != 403:
        return None
    marker = resp.headers.get(REVOCATION_HEADER)
    if marker:
        return marker.strip().lower() or "revoked"
    detail = _refusal_detail(resp)
    if detail:
        for prefix, reason in _LEGACY_REVOCATION_DETAILS:
            if detail.startswith(prefix):
                return reason
    return None


def _join_token(
    body_out: dict[str, Any],
    appliance_id: uuid.UUID,
    log: structlog.stdlib.BoundLogger,
) -> str | None:
    """The k3s join token from a heartbeat response (#3631): sealed to this
    process's key by a current control plane. A plaintext token is still
    read, for the window where this supervisor is newer than the api."""
    sealed = body_out.get("desired_k3s_join_token_sealed")
    if isinstance(sealed, str) and sealed:
        token = sealed_token.open_sealed(sealed, appliance_id)
        if token is None:
            log.warning("supervisor.heartbeat.join_token_unsealable")
        return token
    plain = body_out.get("desired_k3s_join_token")
    return plain if isinstance(plain, str) else None


def heartbeat_once(
    cfg: SupervisorConfig,
    appliance_id: uuid.UUID,
    session_token: str | None,
    identity: Identity,
    client: httpx.Client,
    log: structlog.stdlib.BoundLogger,
) -> bool | None:
    """One heartbeat round-trip + trigger-file follow-up.

    Never raises. Logs every error path so a real outage shows up in
    journalctl without taking down the supervisor process.

    Returns True when the control plane long-poll-held the heartbeat, False
    when it answered without holding, and None when the heartbeat did not land:
    it never answered (a transport error: DNS, connect, timeout, #1805) or it
    answered 5xx (#3020). The loop re-sends a None sooner than the interval
    (``next_heartbeat_delay``).

    #3020 — the kube API housekeeping after an accepted heartbeat runs on the
    housekeeping worker, and this waits for it at most ``HOUSEKEEPING_WAIT_S``
    (``_Housekeeper``).
    """
    state = appliance_state.collect()
    # #358 Phase 1b — ask the control plane to long-poll-hold this
    # heartbeat (Redis-woken) up to the interval so operator commands start
    # in ~0 s. Old control planes ignore it + return at once; the widened
    # client timeout below covers the hold.
    hold_s = max(0, int(cfg.heartbeat_interval_seconds))
    # #3020 — the previous tick's housekeeping may still be writing these.
    with _evict_lock:
        evicted_report = sorted(_evicted_pending)
        evict_pending_report = dict(_evict_reasons)
    body: dict[str, Any] = {
        "appliance_id": str(appliance_id),
        "wait_seconds": hold_s,
        "session_token": session_token,
        "capabilities": _capabilities_payload(),
        **state,
        # #170 Phase E2 — probe UDP+TCP/53 + UDP/67 every tick. Empty
        # dict explicitly clears any prior conflict server-side;
        # ``None`` would skip the overwrite, which isn't what we want
        # if the conflict went away. The probe is cheap (``ss``) so
        # running it every heartbeat is fine.
        "port_conflicts": probe_port_conflicts(),
        # #593 — a self-partition refusal, or {} when healthy. Without this the
        # guard is silent: the control plane keeps re-shipping the same wrong
        # body from the same stale row and nothing surfaces the divergence.
        # ``{}`` (not None) so a healed node explicitly CLEARS the row, exactly
        # as port_conflicts does; None is reserved for "an old supervisor didn't
        # report", which must leave the stored value untouched.
        "firewall_state": appliance_state.read_firewall_state() or {},
        # #272 Phase 9 — report the nodes this seed evicted on prior ticks
        # so the backend clears their ``evict_requested`` flag + settles them
        # to ``left``. Empty on non-seed / nothing-evicted. #1284 — only once
        # etcd no longer lists the node; ``evict_pending`` says why the rest
        # are still waiting.
        "evicted_node_names": evicted_report,
        "evict_pending": evict_pending_report,
    }
    # #6252 — a join held for the firewall past its limit reads as a failed
    # join with its reason. The control plane keeps the promote for its retry
    # window, so a ruleset applied later still joins.
    if _join_firewall_gate.reason:
        body["cluster_join_state"] = "failed"
        body["cluster_join_reason"] = _join_firewall_gate.reason
        body["cluster_transition_id"] = _join_firewall_gate.transition_id or ""
        # No age: it would prove this verdict for a promote made since (#1903),
        # which only the transition id may do.
        body["cluster_join_state_age_s"] = None
    # #170 Wave D follow-up — surface the outcome of the previous
    # heartbeat's compose-lifecycle apply. Empty / None on the first
    # heartbeat or before any role assignment has been issued.
    last_lifecycle_state, last_lifecycle_reason = _read_lifecycle_state(cfg.state_dir)
    if last_lifecycle_state is not None:
        body["role_switch_state"] = last_lifecycle_state
        if last_lifecycle_reason is not None:
            body["role_switch_reason"] = last_lifecycle_reason
    # #4646 — roles held back for a missing agent key. Only sent once an apply
    # has recorded the state, so a fresh node leaves the stored value alone.
    awaiting_key = _read_awaiting_key(cfg.state_dir)
    if awaiting_key is not None:
        body["roles_awaiting_key"] = awaiting_key

    # #170 Wave E — service-container watchdog. Every
    # ``_WATCHDOG_INTERVAL_S`` we snapshot the running containers and
    # diff against the supervisor's persisted role assignment; the
    # result rides on every heartbeat (cached between watchdog runs so
    # the Fleet UI doesn't see the field flicker between probes). On
    # the appliance only — docker/k8s deployments don't run this
    # lifecycle path, so the watchdog has nothing to watch.
    global _last_watchdog_at, _cached_role_health
    if appliance_state.detect_deployment_kind() == "appliance":
        # #3020 — not while the previous tick's housekeeping is still running:
        # a heal must never race the role lifecycle's apply. It stays due and
        # runs on the next heartbeat.
        if _watchdog_check_due() and not _housekeeper.busy():
            try:
                env_file = cfg.state_dir / _ROLE_ENV_FILENAME
                # #2808 — no heal while the node is not approved: the revoked
                # teardown keeps the role env, and healing from it brought
                # DNS and DHCP back on a node taken out of service.
                _cached_role_health = watchdog.check_health(
                    env_file, held_by=approval_state.role_services_hold(cfg.state_dir)
                )
                _last_watchdog_at = time.monotonic()
            except Exception as exc:  # noqa: BLE001
                # Never let a watchdog crash kill the heartbeat path.
                log.warning("supervisor.watchdog.crashed", error=str(exc))
        if _cached_role_health:
            body["role_health"] = _cached_role_health

        # #59 — host NICs (ens18, cni0, …) for the appliance-vantage
        # packet-capture interface picker. Only shipped when non-empty so
        # a transient empty /run/udev read never wipes the learned set.
        try:
            ifaces = appliance_state.host_network_interfaces()
            if ifaces:
                body["host_interfaces"] = ifaces
        except Exception as exc:  # noqa: BLE001 — never break the heartbeat
            log.warning("supervisor.host_interfaces.failed", error=str(exc))

        # #272 Phase 9b — report the seed's etcd snapshot inventory (read
        # from the k3s ETCDSnapshotFile CRs over the kubeapi, no host k3s
        # binary needed) so Fleet can show recoverable snapshots without an
        # operator SSH. Seed-only: the kubeapi read on a non-control-plane
        # node 403s / returns [] (the helper swallows it). Plus the
        # guided-restore .state sidecar, so the backend can settle the
        # desired snapshot once the runner reports ``done``.
        if appliance_state.detect_appliance_variant() == "control-plane":
            from . import k8s_api  # noqa: PLC0415

            body["etcd_snapshots"] = k8s_api.list_etcd_snapshots()
        restore_state, restore_reason = appliance_state.read_cluster_restore_state()
        if restore_state is not None:
            body["restore_state"] = restore_state
            body["restore_reason"] = restore_reason
    url_path = "/api/v1/appliance/supervisor/heartbeat"
    # #272 — cluster members POST to the in-cluster api Service; remote
    # agents to their configured CONTROL_PLANE_URL. See
    # ``_effective_control_plane_url``.
    url = _effective_control_plane_url(cfg).rstrip("/") + url_path

    # #170 Wave D follow-up — cert auth supersedes session-token
    # auth once the cert is on disk. Build the headers + sign with
    # the supervisor's Ed25519 private key; the backend's
    # cert_auth.py middleware validates the chain + signature + the
    # timestamp skew. When no cert yet (pre-approval), fall through
    # to the session_token body field — same shape as today.
    cached_cert = load_cert(cfg.state_dir)
    if cached_cert is not None:
        # #3631 — a join token for this node comes back sealed to this key
        # (only on a cert-signed heartbeat, the only kind that gets one).
        body["join_token_public_key"] = sealed_token.public_key_b64()

    # #1747 — Postgres refuses U+0000 in a text value, so ONE NUL anywhere in
    # this body (a host sidecar left NUL-filled by a power loss) makes the
    # api answer 422 to every heartbeat and the node's Fleet row freezes for
    # good. The slot-upgrade readers scrub their own values; this is the
    # backstop for every other field read off a host file.
    nul_fields: list[str] = []
    body = _strip_nul(body, "", nul_fields)
    if nul_fields:
        log.warning("supervisor.heartbeat.nul_stripped", fields=nul_fields[:20])
    # #3631 — the signature covers the body, so serialise it once and send
    # exactly the bytes that were signed.
    body_bytes = encode_json(body)

    headers: dict[str, str] = dict(JSON_CONTENT_TYPE)
    if cached_cert is not None:
        try:
            headers.update(
                build_auth_headers(
                    "POST",
                    url_path,
                    cached_cert,
                    identity.private_key,
                    appliance_id,
                    body_bytes,
                )
            )
            # #411 — KEEP the session token in the body as a fallback even
            # when we present a cert. The server prefers the cert; if cert-
            # auth doesn't validate (the cert pipeline isn't proven in the
            # field yet), it falls back to the session token rather than
            # 403ing. Previously we popped the token here in anticipation of
            # cert-only enforcement — but combined with #400 C1 removing the
            # approved-state bypass, that left the heartbeat with no usable
            # credential whenever cert-auth wasn't accepted, silently
            # killing reboot / fleet-upgrade / role delivery. Re-add the pop
            # once cert-auth is enforced end-to-end (the #411 follow-up).
        except Exception as exc:  # noqa: BLE001
            log.warning("supervisor.heartbeat.cert_auth_skipped", error=str(exc))

    read_timeout = float(hold_s) + 10.0
    resp = None
    # #4428 — when this request leaves; a netif confirm must postdate the apply.
    request_sent_at = time.time()
    # Three attempts at most: the node-local Service over TLS, then (on a node
    # whose api predates the TLS listener, #4430) the same Service over http,
    # then (when that had no answer) the fallback target, in the same call so a
    # node whose api pod is away loses one connect timeout, not a whole
    # heartbeat interval.
    send = client
    retry_client: httpx.Client | None = None
    for _attempt in range(3):
        timeout = httpx.Timeout(read_timeout)
        if url.startswith(_LOCAL_URLS):
            timeout = httpx.Timeout(read_timeout, connect=_LOCAL_API_CONNECT_TIMEOUT_S)
        try:
            resp = send.post(url, content=body_bytes, headers=headers, timeout=timeout)
        except httpx.HTTPError as exc:
            # #4430 — a TLS attempt that could not CONNECT, before any TLS
            # heartbeat has ever worked here, is an api without the listener
            # (mid rolling upgrade), not a node without an api pod: retry the
            # same Service over http and do not count it against the Service.
            # A verification failure is never that (handled just below).
            if (
                url.startswith(_CLUSTER_TLS_URLS)
                and not cp_tls.is_verification_failure(exc)
                and not isinstance(exc, httpx.ReadTimeout)
                and _note_api_tls_missing(cfg)
            ):
                log.warning("supervisor.heartbeat.failed", error=str(exc))
                url = _effective_control_plane_url(cfg).rstrip("/") + url_path
                if retry_client is not None:
                    retry_client.close()
                retry_client = _fallback_client(cfg, url)
                if retry_client is None:
                    return None
                send = retry_client
                continue
            # A read timeout means an api pod took the request; anything else
            # (refused, connect timeout, no endpoint, DNS) means the node-local
            # Service has none.
            # (A certificate failure did reach one, #4430: not "down".)
            note_local_api_result(
                url, isinstance(exc, httpx.ReadTimeout) or cp_tls.is_verification_failure(exc)
            )
            # Transient network / DNS / timeout — don't count toward
            # revocation strikes. The control plane is unreachable, not
            # rejecting us; once it comes back the 200 path resumes.
            log.warning("supervisor.heartbeat.failed", error=str(exc))
            # #1219 — the control plane presented a certificate other than the
            # pinned one. Re-pin if its CA vouches for the new one (a rotation),
            # refuse if not (an interception). The next heartbeat uses the result.
            if cp_tls.is_verification_failure(exc):
                cp_tls.try_repin(cfg.state_dir, url)
                if retry_client is not None:
                    retry_client.close()
                return None
            retry = _effective_control_plane_url(cfg).rstrip("/") + url_path
            if retry == url:
                if retry_client is not None:
                    retry_client.close()
                return None
            url = retry
            # ``client`` was built for the node-local URL (plain http, no
            # certificate), so it carries no pin. The fallback gets a client
            # built the way an ordinary heartbeat to that URL is: from the
            # CURRENT pin file, so a re-pin since this process started is
            # honoured, and never from the default trust store.
            retry_client = _fallback_client(cfg, retry)
            if retry_client is None:
                return None
            send = retry_client
            continue
        note_local_api_result(url, True)
        if url.startswith(_CLUSTER_TLS_URLS):
            _note_api_tls_ok(cfg)
        break
    if retry_client is not None:
        retry_client.close()
    if resp is None:
        return None
    revocation = revocation_reason(resp)
    if revocation is None and resp.status_code == 403 and _cert_expired(resp):
        log.error(
            "supervisor.heartbeat.cert_expired",
            code=CERT_EXPIRED_CODE,
            detail=_refusal_detail(resp),
            appliance_id=str(appliance_id),
            action=(
                "the session token was not accepted either, so the control plane "
                "cannot renew the certificate; revoke this appliance on the Fleet "
                "page, delete it there for good and pair it again. Role services "
                "keep serving"
            ),
        )
        return False
    if revocation is None and resp.status_code in (403, 404):
        # #2798 — a refusal that is NOT the control plane's revocation
        # answer: a 404 (a proxy, an api whose router is not mounted, an
        # older api whose registration flag was switched off) or a 403
        # without the marker. None of these says the row is gone, so it is
        # no strike and nothing is torn down: the role services keep
        # serving from the last applied assignment (non-negotiable #5) and
        # this keeps being logged until the heartbeat is accepted again.
        log.warning(
            "supervisor.heartbeat.refused_not_revocation",
            status_code=resp.status_code,
            detail=_refusal_detail(resp),
            appliance_id=str(appliance_id),
        )
        return False
    if revocation is not None:
        # 403 marked as a revocation: the row is revoked, or no row
        # accepts our credential (deleted, or re-keyed). Increment the
        # consecutive-strike counter; flip to ``revoked`` once
        # REVOCATION_STRIKE_LIMIT in a row, which de-noises a short
        # control-plane restart.
        prior_state = approval_state.read_state(cfg.state_dir)
        new_state, strikes = approval_state.record_revocation_signal(
            cfg.state_dir, revocation
        )
        log.warning(
            "supervisor.heartbeat.rejected",
            status_code=resp.status_code,
            revocation=revocation,
            strikes=strikes,
            new_state=new_state,
            appliance_id=str(appliance_id),
        )
        # Tear down any supervised service containers whenever we're
        # in the revoked state and any are still running. The first
        # invocation is the threshold crossing; subsequent invocations
        # catch host-reboot recovery.
        #
        # Phase 7 retired the docker compose teardown: ``tear_down_
        # supervised_services`` now ``DELETE``s the HelmChart CR via
        # the local kubeapi. helm-controller catches the delete +
        # runs ``helm uninstall`` against the spatium namespace.
        # Idempotent — calling on every revoked heartbeat is a no-op
        # once the CR is gone.
        if new_state == "revoked":
            if appliance_state.detect_deployment_kind() == "appliance":
                try:
                    lifecycle = tear_down_supervised_services()
                    # #2801 — the stamp says the role chart for this env is
                    # applied, and the teardown just un-applied it. Left in
                    # place, the first accepted heartbeat after the node is
                    # approved again (same row, or a re-registration that
                    # restored its roles) renders the same env, matches the
                    # stamp and skips the apply, so DNS and DHCP stayed down
                    # until the watchdog's next pass (up to 5 min).
                    _clear_last_apply_hash(cfg.state_dir)
                    if lifecycle.stopped:
                        log.warning(
                            "supervisor.heartbeat.revoked_teardown",
                            state=lifecycle.state,
                            stopped=list(lifecycle.stopped),
                            reason=lifecycle.reason,
                            transition=(prior_state != "revoked"),
                        )
                    else:
                        # #1884 — a teardown that took nothing down says why. It
                        # returned in silence while the kubeapi was out of reach
                        # (a revoked member its peers had already fenced out),
                        # on every revoked heartbeat. It is tried again on the
                        # next one.
                        log.warning(
                            "supervisor.heartbeat.revoked_teardown_incomplete",
                            state=lifecycle.state,
                            reason=lifecycle.reason,
                            transition=(prior_state != "revoked"),
                        )
                except Exception as exc:  # noqa: BLE001
                    log.warning(
                        "supervisor.heartbeat.revoked_teardown_failed",
                        error=str(exc),
                    )
        return False
    if resp.status_code >= 500:
        # 5xx is the control plane crashing mid-flight, not a
        # deliberate rejection — don't count toward revocation.
        #
        # #3020 — and it did not land, so it is re-sent as soon as one that
        # never reached the control plane (None: #1805's 5 s, doubling). The
        # heartbeat handler answers a database outage (a failover, a restarted
        # primary) with 503 and Retry-After: 1, and the maintenance middleware's
        # own database read with a bare 500; returning False waited the whole
        # interval after either, which after a held heartbeat made a gap of
        # about 60 s, and with the housekeeping stall before it 92 s.
        log.warning(
            "supervisor.heartbeat.server_error",
            status_code=resp.status_code,
        )
        return None
    if resp.status_code != 200:
        log.warning(
            "supervisor.heartbeat.unexpected_status",
            status_code=resp.status_code,
        )
        return False
    # Heartbeat accepted — clear any prior strike counter and stamp
    # ``approved`` if we weren't there yet.
    #
    # #2808 — remember whether the role services were held (revoked or
    # pending) up to now. The watchdog no longer heals a held node, so the
    # first accepted heartbeat is what brings its roles back, and it must
    # apply whatever the stamp says: the stamp may still name the env the
    # teardown un-applied.
    held_until_now = approval_state.role_services_hold(cfg.state_dir)
    approval_state.record_success(cfg.state_dir)

    # #3631 — a control plane that checks the current signature form says so
    # on every heartbeat answer. One that does not (an older build: a remote
    # appliance paired to a control plane not yet upgraded, or a pod not yet
    # rolled) refused our signature, accepted this heartbeat on the session
    # token, and would refuse every proxy request too; sign the form it
    # checks until it advertises the current one.
    switched = note_control_plane_signature_support(resp.headers)
    if switched is not None:
        log.warning(
            "supervisor.heartbeat.signature_form",
            signing=switched,
            reason=(
                "control plane does not check the current signature form; "
                "using the older one until it is upgraded"
                if switched == "legacy"
                else "control plane checks the current signature form"
            ),
        )

    try:
        body_out = resp.json()
    except ValueError:
        log.warning("supervisor.heartbeat.bad_json")
        return False
    # #358 Phase 1b — True when the control plane long-poll-held this
    # heartbeat (new server); lets the loop re-arm the hold immediately.
    held = bool(body_out.get("long_poll"))
    # #1710 — keep the rolling upgrade's hold on the shared charts (or clear
    # it) before anything below applies the role chart.
    record_shared_chart_hold(cfg.state_dir / _ROLE_ENV_FILENAME, body_out.get("shared_chart_hold"))

    # #170 Wave D follow-up — pick up cert + CA chain on the first
    # heartbeat after approval. Subsequent heartbeats include the
    # same bytes; ``save_cert`` is content-addressed so re-saving
    # the same body is a disk no-op.
    cert_pem = body_out.get("cert_pem")
    ca_chain_pem = body_out.get("ca_chain_pem")
    if cert_pem and ca_chain_pem:
        try:
            save_cert(cfg.state_dir, cert_pem, ca_chain_pem)
            if cached_cert is None:
                log.info(
                    "supervisor.heartbeat.cert_received",
                    cert_expires_at=body_out.get("cert_expires_at"),
                )
        except OSError as exc:
            log.warning("supervisor.heartbeat.cert_save_failed", error=str(exc))

    desired_version = body_out.get("desired_appliance_version")
    desired_url = body_out.get("desired_slot_image_url")
    desired_sha256 = body_out.get("desired_slot_image_sha256")
    desired_tls_insecure = bool(body_out.get("desired_slot_image_tls_insecure"))
    desired_next_boot_slot = body_out.get("desired_next_boot_slot")
    desired_default_slot = body_out.get("desired_default_slot")
    reboot_requested = bool(body_out.get("reboot_requested"))
    # #3008 — the cancel this heartbeat reported is done with only when the
    # response proves the request retired (``reboot_requested`` false); an
    # older api ignores the report and still sends ``true``.
    reboot_in_response = body_out.get("reboot_requested")
    appliance_state.ack_reboot_cancel(
        state.get("reboot_cancelled_boot_id"),  # type: ignore[arg-type]
        reboot_in_response if isinstance(reboot_in_response, bool) else None,
    )
    clear_upgrade_requested = bool(body_out.get("clear_upgrade_requested"))

    # #786 — an explicit "Clear failed upgrade" outranks everything below.
    # Handled BEFORE the desired-upgrade branch so a clear issued while a
    # failed desired-state is still on the row resets the host in the same
    # heartbeat, and before the passive heal because only this path is
    # allowed to remove a stranded trigger file.
    if clear_upgrade_requested:
        if appliance_state.apply_clear_upgrade_command():
            log.info("supervisor.heartbeat.clear_upgrade_applied")

    if desired_version and desired_url:
        if appliance_state.maybe_fire_fleet_upgrade(
            desired_version,
            desired_url,
            desired_sha256,  # type: ignore[arg-type]
            desired_tls_insecure,
        ):
            log.info(
                "supervisor.heartbeat.upgrade_trigger_fired",
                desired_version=desired_version,
            )
    else:
        # #386 Part B — no upgrade desired (cleared via Cancel, or never
        # set). Drop the fire-once marker so a future Apply re-fires, and
        # heal a stale ``failed`` state so a cancelled attempt stops
        # sticking on the Fleet chip.
        appliance_state.clear_fleet_upgrade_marker()
    # Per-slot boot intents. Both compare against the freshly-collected
    # local state (snapshotted at the top of this function) so a
    # supervisor that just rebooted into the requested slot doesn't
    # re-fire — the backend will auto-clear the desired field on the
    # next heartbeat once it sees current_slot / durable_default match.
    if desired_next_boot_slot:
        if appliance_state.maybe_fire_set_next_boot(
            desired_next_boot_slot,
            state.get("current_slot"),  # type: ignore[arg-type]
        ):
            log.info(
                "supervisor.heartbeat.set_next_boot_trigger_fired",
                desired_slot=desired_next_boot_slot,
            )
    else:
        # #3284: no Boot once on the row (retired, or never made): the next
        # request is a new one, so forget the run fired for the last.
        appliance_state.forget_set_next_boot_fire()
    if desired_default_slot:
        if appliance_state.maybe_fire_set_default(
            desired_default_slot,
            state.get("durable_default"),  # type: ignore[arg-type]
        ):
            log.info(
                "supervisor.heartbeat.set_default_trigger_fired",
                desired_slot=desired_default_slot,
            )
    if reboot_requested:
        if appliance_state.maybe_fire_reboot(True):
            log.info("supervisor.heartbeat.reboot_trigger_fired")

    # #5368 — the control plane's go to renew k3s's certificates (one node at
    # a time, decided there). Fires once per grant id.
    rotate_grant = body_out.get("k3s_cert_rotate_grant")
    if body_out.get("rotate_k3s_certs") and isinstance(rotate_grant, int):
        if appliance_state.maybe_fire_k3s_cert_rotate(rotate_grant):
            log.info("supervisor.heartbeat.k3s_cert_rotate_fired", grant=rotate_grant)

    # Issue #165 — operator-set timezone. Empty / missing → no
    # override (host stays on install-time default). Non-empty +
    # different from the host runner's last-applied → trigger
    # ``spatiumddi-tz-reload`` via the trigger-file convention the
    # SNMP / chrony / firewall / slot-upgrade runners all use.
    desired_timezone = body_out.get("desired_timezone")
    if desired_timezone and isinstance(desired_timezone, str):
        if appliance_state.maybe_fire_timezone(desired_timezone):
            log.info(
                "supervisor.heartbeat.timezone_trigger_fired",
                desired_timezone=desired_timezone,
            )

    # #393 — appliance console mode. Always evaluated (a definite value, not an
    # opt-in override like timezone); maybe_fire_console_mode short-circuits
    # against its applied sidecar so it only writes the grubenv trigger on a
    # real change. Applies next reboot.
    desired_console_mode = body_out.get("desired_console_mode")
    if appliance_state.maybe_fire_console_mode(
        desired_console_mode if isinstance(desired_console_mode, str) else None
    ):
        log.info(
            "supervisor.heartbeat.console_mode_trigger_fired",
            desired_console_mode=desired_console_mode,
        )

    # Issue #346 — appliance host-config (snmp / chrony / lldp). The control
    # plane ships each rendered block + its config_hash; the maybe_fire_*
    # writers compare against their applied-hash sidecar and fire the matching
    # host-side reload trigger only when it differs (appliance-only, idempotent
    # — safe to call every heartbeat). This is the runtime-activation path for
    # #153 / #154 / #343.
    if appliance_state.maybe_fire_snmp_reload(body_out.get("snmp_settings")):
        log.info("supervisor.heartbeat.snmp_trigger_fired")
    if appliance_state.maybe_fire_ntp_reload(body_out.get("ntp_settings")):
        log.info("supervisor.heartbeat.ntp_trigger_fired")
    if appliance_state.maybe_fire_lldp_reload(body_out.get("lldp_settings")):
        log.info("supervisor.heartbeat.lldp_trigger_fired")
    # Issue #156 — rsyslog forwarding config-reload trigger.
    if appliance_state.maybe_fire_syslog_reload(body_out.get("syslog_settings")):
        log.info("supervisor.heartbeat.syslog_trigger_fired")
    # Issue #157 — SSH authorized_keys + sshd config-reload trigger.
    if appliance_state.maybe_fire_ssh_reload(body_out.get("ssh_settings")):
        log.info("supervisor.heartbeat.ssh_trigger_fired")
    # #5486 — the install-time keys we just reported are now in the bundle.
    if appliance_state.ack_ssh_install_keys(body_out.get("ssh_settings")):
        log.info("supervisor.heartbeat.ssh_install_keys_imported")
    # Issue #158 — systemd-resolved config-reload trigger.
    if appliance_state.maybe_fire_resolver_reload(body_out.get("resolver_settings")):
        log.info("supervisor.heartbeat.resolver_trigger_fired")
    # Issue #155 — APT sources / proxy / GPG-key config-reload trigger.
    if appliance_state.maybe_fire_apt_reload(body_out.get("apt_settings")):
        log.info("supervisor.heartbeat.apt_trigger_fired")
    # #989 item 3 — removable (USB) disk mount plane. Unlike its
    # siblings this block is PER-APPLIANCE, so it is rendered from the
    # appliance row rather than from platform settings.
    if appliance_state.maybe_fire_removable_reload(body_out.get("removable_settings")):
        log.info("supervisor.heartbeat.removable_trigger_fired")
    # #4428 — additional network interfaces (per-appliance). Applied with
    # a rollback: the heartbeat response we are handling right now is the
    # proof the node still reaches the control plane, so it also confirms.
    if appliance_state.maybe_fire_netif_reload(body_out.get("netif_settings")):
        log.info("supervisor.heartbeat.netif_trigger_fired")
    if appliance_state.maybe_confirm_netif(
        body_out.get("netif_settings"), request_sent_at
    ):
        log.info("supervisor.heartbeat.netif_confirmed")

    role_assignment = body_out.get("role_assignment") or {}

    # #170 Wave C3 — render + apply the nftables drop-in. Phase 9
    # (#183) gates this behind cfg.in_pod_firewall_enabled (default
    # off): the supervisor runs in a k3s pod where the host's
    # /etc/nftables.conf isn't visible, so `nft -f` fails on every
    # heartbeat. The host's static /etc/nftables.conf already opens
    # SSH/53/67/80/443 and the role pods use hostNetwork=true, so
    # the in-pod drop-in is duplicative — kept here only for the
    # operator-CIDR-allowlist (Phase 6 kubeapi_expose_cidrs) case,
    # which needs a host-side trigger-file path before it works
    # in-pod (Phase 9 follow-up).
    # #272 Phase 7b — control-plane peer firewall openings. The base
    # appliance /etc/nftables.conf only accepts :6443 from the pod CIDR,
    # so a multi-node join + etcd quorum is dropped without opening the
    # k3s server ports to the peer node IPs. Unlike the role-driven
    # rules (which the host static config already covers, hence the
    # default-off in_pod_firewall_enabled gate), the peer openings are
    # ESSENTIAL — apply them whenever the control plane hands us a peer
    # set, regardless of that gate.
    cluster_peer_cidrs = body_out.get("cluster_peer_cidrs") or []
    # #285 Phase 1 — derived firewall inputs the control plane now ships:
    # pod/service CIDR widen the 6443 accept (in-cluster apiserver access).
    # cp_member_count + the VIP gate whether MetalLB memberlist (7946) is
    # opened, and cp_member_count >= 2 drives the bootstrap-sentinel retire
    # directive the renderer emits.
    fw_pod_cidrs = body_out.get("firewall_pod_cidrs") or []
    fw_service_cidrs = body_out.get("firewall_service_cidrs") or []
    fw_cp_member_count = int(body_out.get("control_plane_size") or 1)
    fw_vip_configured = bool(body_out.get("desired_control_plane_vip") or "")
    # #285 Phase 6 — operator Web-UI source restriction (empty = open).
    fw_web_ui_cidrs = body_out.get("web_ui_allowed_cidrs") or []
    # #1009 — the EFFECTIVE ssh scope (empty unless the operator turned
    # lockdown on). Non-empty retires the baked port-22 floor and scopes
    # the management line; absent from an older control plane, which
    # keeps the floor — the safe direction.
    fw_ssh_scope_cidrs = body_out.get("ssh_scope_cidrs") or []
    # #285 Phase 2a — bundle-first / renderer-fallback dispatch. When the
    # control plane has firewall authority (firewall_enabled on → a non-empty
    # ``firewall_settings.config_hash``), pipe its server-rendered body to the
    # host runner. Otherwise (master switch off, or an OLD control plane that
    # doesn't ship the block) fall back to the in-pod renderer. Both render
    # the BYTE-IDENTICAL body, so applied state is the same whichever ran —
    # this is what makes the rolling upgrade (supervisor/control-plane skew in
    # either direction) safe.
    #
    # #6252 — before the promote/demote block below: the join stops k3s and
    # this pod with it, so the ruleset has to be on its way first, and the join
    # waits for it.
    #
    # A node not yet approved is told none of the inputs, so it renders
    # nothing and keeps the ruleset it has.
    firewall_hash = None
    if body_out.get("state") != "pending_approval":
        firewall_hash = _dispatch_firewall(
            body_out.get("firewall_settings"),
            role_assignment,
            log,
            cluster_peer_cidrs,
            pod_cidrs=fw_pod_cidrs,
            service_cidrs=fw_service_cidrs,
            cp_member_count=fw_cp_member_count,
            vip_configured=fw_vip_configured,
            web_ui_allowed_cidrs=fw_web_ui_cidrs,
            ssh_scope_cidrs=fw_ssh_scope_cidrs,
        )

    # #272 Phase 7b — control-plane promote/demote. The host-side runner
    # (spatium-cluster-join) reconfigures k3s + reports back via the
    # .state sidecar that collect() ships on the next heartbeat; the
    # backend then settles cluster_role + clears the desired-state.
    desired_cluster_role = body_out.get("desired_cluster_role")
    if desired_cluster_role != "member":
        _join_firewall_gate.clear()
    if desired_cluster_role == "member":
        # #6252 — with peers to reach, the join waits until the ruleset naming
        # them is loaded. A refused body (None) holds too: nothing says the
        # ruleset in force opens the ports.
        wanted_hash = (firewall_hash or "") if cluster_peer_cidrs else None
        transition_id = body_out.get("desired_cluster_transition_id")
        if appliance_state.maybe_fire_cluster_join(
            desired_cluster_role,
            body_out.get("desired_k3s_server_url"),  # type: ignore[arg-type]
            _join_token(body_out, appliance_id, log),
            transition_id,  # type: ignore[arg-type]
            body_out.get("desired_cluster_transition_age_s"),  # type: ignore[arg-type]
            hold=lambda: _join_firewall_gate.hold(wanted_hash, transition_id, log),
        ):
            log.info(
                "supervisor.heartbeat.cluster_join_trigger_fired",
                server_url=body_out.get("desired_k3s_server_url"),
            )
    elif desired_cluster_role == "none":
        # #1261 — lower the synchronous block before this node's k3s goes
        # (CNPG moves the primary off it then), not after. Only while the
        # leave has not started: once k3s is down there is no apiserver here.
        # #5582: then wait until the primary runs on a node that stays.
        if appliance_state.cluster_leave_pending() and (
            _leave_sync_gate.hold(body_out, log)
            or _leave_primary_gate.hold(log, since=_leave_sync_gate.since)
        ):
            pass
        elif appliance_state.maybe_fire_cluster_leave(desired_cluster_role):
            log.info("supervisor.heartbeat.cluster_leave_trigger_fired")
    else:
        _leave_sync_gate.clear()
        _leave_primary_gate.clear()
        # #590 — no desired cluster role: the control plane settled this
        # episode (or gave up on it after a reported ``failed``). Two
        # cleanups, both of which make the NEXT promote work:
        #   1. Drop the attempt ledger, or a re-promote against the same
        #      seed would inherit an exhausted budget and never fire.
        #   2. Retire the terminal .state verdict, or re-reporting it would
        #      clear the next promote's desired-state before its join fired.
        appliance_state.reset_cluster_join_attempts()
        appliance_state.mark_cluster_join_state_consumed()
    # #6298 — last: a wanted join or leave was just renamed over an earlier
    # boot's, so what is still left from one is not wanted, or is held.
    appliance_state.drop_leftover_cluster_triggers()

    # #272 Phase 9b — guided etcd restore. The backend stamps
    # ``desired_restore_snapshot`` only on the seed row (after a superadmin
    # + typed-hostname confirm), so this fires only on the seed. The
    # host-side spatium-cluster-restore runner does the destructive
    # cluster-reset; collect() ships the .state sidecar back so the backend
    # clears the desired-state once it lands ``done``.
    restore_snapshot = body_out.get("desired_restore_snapshot")
    if appliance_state.maybe_fire_cluster_restore(restore_snapshot):  # type: ignore[arg-type]
        log.warning(
            "supervisor.heartbeat.cluster_restore_trigger_fired",
            snapshot=restore_snapshot,
        )

    # #277 — scale the CNPG postgres cluster + control-plane workload
    # replicas to the committed member count. Only the SEED acts (the
    # spatium-control HelmChart lives there; on members the GET 404s and
    # this is a no-op). The seed is the lone control-plane-variant node;
    # promoted members are `appliance` variant. Idempotent — patches
    # only when the rendered cp-size differs, so it converges one tick
    # after a promote/demote settles and stays quiet otherwise.
    cp_size = body_out.get("control_plane_size")
    run_seed_housekeeping = (
        isinstance(cp_size, int)
        and cp_size >= 1
        and appliance_state.detect_appliance_variant() == "control-plane"
    )

    def _seed_housekeeping() -> None:
        # #3020 — the seed's kube API work, run on the housekeeping worker with
        # the role lifecycle at the end of this function (``_Housekeeper``), not
        # inline here: through a node loss its calls that reach the lost node
        # time out at 10 s each, and the next heartbeat waited for every one.
        # It reads only this heartbeat's answer, so the role env render below no
        # longer waits for it either.
        from . import k8s_api, postgres_lost_copy  # noqa: PLC0415

        # #6514 — first of all, so that a node which is promoted again does not
        # wait for the rest: the members the control plane wants beside this
        # node. It is the control plane's own list, never the one the firewall
        # step fills in from live membership (defence 1 in _maybe_apply_firewall).
        peers_published, peers_err = k8s_api.publish_cluster_peers(
            os.environ.get("NODE_NAME") or os.environ.get("APPLIANCE_HOSTNAME") or "",
            [str(c) for c in cluster_peer_cidrs],
        )
        if not peers_published:
            log.warning("supervisor.heartbeat.cluster_peers_publish_failed", error=peers_err)

        # #272 — write the supervisor-owned overrides to HelmChartConfigs
        # (reboot-safe). Patching the HelmChart CR directly is clobbered
        # when k3s re-applies the on-disk firstboot manifest on restart;
        # a HelmChartConfig is a separate CR helm-controller merges on top
        # + the deploy controller never reverts. cp-size + the VIP go on
        # spatium-control; the MetalLB pool on spatium-metallb.
        # Each write MERGES the supervisor's own keys into the live
        # document (operator keys survive, #2024) and only writes when that
        # changes the effective values.
        ml_enabled = bool(body_out.get("desired_metallb_enabled"))
        ml_pool = body_out.get("desired_metallb_pool_addresses") or []
        ml_vip = body_out.get("desired_control_plane_vip") or ""
        # #285 Phase 6 — source-scope the VIP path too (loadBalancerSourceRanges).
        web_ui_cidrs = body_out.get("web_ui_allowed_cidrs") or []
        # #566 decision D1 — BGP mode (export path: advertise the VIP to
        # upstream routers). Folded into the SAME apply_metallb_overrides
        # call below (one combined HelmChartConfig body).
        ml_bgp_enabled = bool(body_out.get("desired_metallb_bgp_enabled"))
        ml_bgp_peers = body_out.get("desired_metallb_bgp_peers") or []
        ml_bgp_advertisements = body_out.get("desired_metallb_bgp_advertisements") or []

        # #272 — the CNPG Cluster carries ``helm.sh/resource-policy: keep``
        # (so a failed-release recovery can't wipe the DB), and the seed
        # sizes it directly here. Idempotent — only patches on a real size
        # change. It runs BEFORE the HelmChartConfig below (#1313): Helm
        # re-applies the kept Cluster on every upgrade and may not force a
        # field this patch wrote, so the chart must render the count this
        # patch leaves, not one it has not written.
        #
        # #1059 — never DOWN while a dead node is being replaced. The replace
        # endpoint drops the replaced row from the committed count at once,
        # so this tick — the one that also deletes the Node below — used to
        # ask for one instance fewer, and every tick after it too, until the
        # replacement was promoted (~10 min). CNPG took the smaller spec while
        # the dead node's pod still read Ready and deleted whichever ready
        # non-primary instance had the highest serial (the dead one by luck,
        # or a healthy replica); on a later tick it refused instead, and the
        # smaller spec then only stopped it re-creating the dead instance —
        # Postgres two of three until the promote restored the count. The
        # eviction tick arms _replace_hold, which keeps the size until the
        # committed count is back (or the operator shrinks on purpose), and
        # patch_cnpg_instances itself defers any scale-down the Cluster
        # reports it cannot take. Scale-up is untouched.
        #
        # #1541 — only a Replace arms the hold (_replace_names); a demote's
        # cleanup eviction instead lets the scale-down past the readiness
        # deferral (_DemoteShrink), because the departed nodes' instances
        # never report ready again.
        hold = _replace_hold.reason(_replace_names(body_out), cp_size)
        shrink = _demote_shrink.allow(body_out.get("demote_evict_node_names") or [], cp_size)
        # #1261 — an accepted demote names its target (``cp_target``) while the
        # leavers still count in ``cp_size``. Lower the synchronous block for
        # it NOW, as its own patch ahead of everything else: once the leavers'
        # standbys stop streaming, CNPG still counts them ready and every
        # commit waits on them until the scale-down below lands. Skipped
        # under a dead-node Replace hold (the replacement restores the count).
        # It goes to this node's own apiserver and is retried here on a
        # transient error (the leavers are tearing their k3s down just then),
        # on the housekeeping worker, so the wait holds up nothing else.
        cp_target = body_out.get("control_plane_size_target")
        cp_target = cp_target if isinstance(cp_target, int) and 1 <= cp_target <= cp_size else None
        if cp_target is not None and cp_target < cp_size and not hold:
            sync_changed, sync_err = k8s_api.lower_cnpg_synchronous_with_retry(cp_target)
            if sync_changed:
                log.info(
                    "supervisor.heartbeat.cnpg_synchronous_lowered",
                    target=cp_target,
                    committed=cp_size,
                )
            elif sync_err:
                log.warning(
                    "supervisor.heartbeat.cnpg_synchronous_lower_failed",
                    error=sync_err,
                    target=cp_target,
                )
        pg_scale = k8s_api.patch_cnpg_instances(
            cp_size, scale_down=not hold, hold_reason=hold, shrink_past_unready=shrink
        )
        _replace_hold.settle(cp_size, pg_scale.current)
        _demote_shrink.settle(cp_size, pg_scale.spec_after(cp_size))
        if pg_scale.scaled:
            log.info("supervisor.heartbeat.cnpg_instances_scaled", size=cp_size)
        elif pg_scale.deferred:
            log.info(
                "supervisor.heartbeat.cnpg_instances_scale_down_deferred",
                size=cp_size,
                current=pg_scale.current,
                ready=pg_scale.ready,
                instances=pg_scale.reported,
                reason=pg_scale.deferred,
            )
        elif pg_scale.error:
            log.warning(
                "supervisor.heartbeat.cnpg_instances_scale_failed",
                error=pg_scale.error,
                size=cp_size,
            )

        # The api / worker memory limits and worker concurrency ride along,
        # sized from this node's RAM (k8s_api.control_plane_resources) — the
        # chart's BYO-cluster defaults gave way before the VM did on the
        # appliance, and a kubectl patch never survived a k3s restart.
        # #2240 — and the api / Postgres CPU limits, sized from this node's
        # CPU count (none when it is unknown: the chart's stand). An
        # appliance upgrading into a new sizing takes one CNPG rolling
        # restart (and an api / worker rollout) on the first heartbeat that
        # writes it; the #1005 guard keeps every later heartbeat quiet.
        #
        # #1313 — CNPG's instance count is the one the patch above left on
        # the Cluster, not cp_size. While #1059's hold keeps the Cluster at
        # 3 during a replace, cp_size is 2, and rendering 2 made the
        # helm-controller's apply conflict with the patch's field on every
        # attempt: the upgrade failed, its recovery uninstalled the release
        # (api, worker, beat, frontend), and each reinstall failed the same
        # way until the replacement was promoted. A tick that could not read
        # the Cluster at all does not know that count, so it leaves the
        # release as it is; the next tick retries.
        #
        # #1313 — and while the hold is armed the rest of the release keeps
        # that size too (_release_size): a replace re-sizes nothing, so it
        # neither rolls the api nor scales it down beside a dead replica.
        cnpg_instances = pg_scale.spec_after(cp_size)
        if cnpg_instances is None:
            log.warning(
                "supervisor.heartbeat.control_plane_overrides_deferred",
                reason="the CNPG Cluster could not be read",
                error=pg_scale.error,
                size=cp_size,
            )
        else:
            release_size = _release_size(cp_size, hold, cnpg_instances)
            cp_changed, cp_err = k8s_api.apply_control_plane_overrides(
                release_size,
                str(ml_vip),
                web_ui_allowed_cidrs=list(web_ui_cidrs),
                mem_total_mib=k8s_api.sizing_memory_mib(cfg.state_dir),
                cpu_count=k8s_api.node_cpu_count(),
                cnpg_instances=cnpg_instances,
                cnpg_ready=pg_scale.ready,
                cnpg_streaming=body_out.get("postgres_streaming_replicas"),
                postgres_synchronous=body_out.get("desired_postgres_synchronous") or {},
                cp_target=None if hold else cp_target,
                # #6129 — absent (an older control plane) is None, which
                # leaves the release's value alone; [] is "none set".
                trusted_proxy_cidrs=body_out.get("desired_trusted_proxy_cidrs"),
            )
            if cp_changed:
                log.info(
                    "supervisor.heartbeat.control_plane_overrides_applied",
                    size=release_size,
                    committed=cp_size,
                    cnpg_instances=cnpg_instances,
                    vip=ml_vip,
                )
            elif cp_err:
                log.warning(
                    "supervisor.heartbeat.control_plane_overrides_failed",
                    error=cp_err,
                    size=cp_size,
                )

        bs_changed, bs_err = k8s_api.apply_metallb_overrides(
            metallb_enabled=ml_enabled,
            pool_addresses=list(ml_pool),
            bgp_enabled=ml_bgp_enabled,
            bgp_peers=list(ml_bgp_peers),
            bgp_advertisements=list(ml_bgp_advertisements),
            hold_frrk8s_external=bool(body_out.get("metallb_hold_frrk8s_external")),
        )
        if bs_changed:
            log.info(
                "supervisor.heartbeat.metallb_overrides_applied",
                enabled=ml_enabled,
                pool=list(ml_pool),
                bgp_enabled=ml_bgp_enabled,
            )
        elif bs_err:
            log.warning("supervisor.heartbeat.metallb_overrides_failed", error=bs_err)

        # #272 Phase 10 — data-plane resolver VIPs. Merges
        # dns.useMetalLBVIP / dns.vip / dhcpKea.relayVIP into the
        # spatiumddi-appliance HelmChartConfig, leaving every other key
        # (an operator's dnsBind9.resources, #2024) as it is. Inert until
        # the chart exists, i.e. until a DNS/DHCP role is assigned.
        dns_vip = body_out.get("desired_dns_vip") or ""
        relay_vip = body_out.get("desired_dhcp_relay_vip") or ""
        dp_changed, dp_err = k8s_api.apply_dataplane_vip_overrides(
            dns_vip=str(dns_vip), dhcp_relay_vip=str(relay_vip)
        )
        if dp_changed:
            log.info(
                "supervisor.heartbeat.dataplane_vip_overrides_applied",
                dns_vip=dns_vip,
                dhcp_relay_vip=relay_vip,
            )
        elif dp_err:
            log.warning(
                "supervisor.heartbeat.dataplane_vip_overrides_failed", error=dp_err
            )

        # #272 Phase 9 — dead-node replacement. The seed deletes each k8s
        # Node the backend flagged for eviction (deleting the Node makes
        # k3s drop the etcd member).
        #
        # #1284 — the Node is not the member. A node can be an etcd voter
        # with no Node (a failed joiner whose own re-join made it a voter,
        # then died before its Node registered): the DELETE answers 404,
        # which delete_node counts as success, and k3s has no Node to remove
        # the member through. So a deleted (or absent) Node only hands the
        # name to etcd_evict, whose host runner removes the node's etcd
        # member and reports what etcd lists. A name is stashed in
        # ``_evicted_pending`` (reported next heartbeat, so the backend
        # settles the row ``left``) only once etcd no longer has it.
        evict_names = [str(n) for n in (body_out.get("evict_node_names") or [])]
        evict_addresses = body_out.get("evict_node_addresses") or {}
        evicted_now: list[str] = []

        def _delete_replaced_node(name: str) -> bool:
            ok, evict_err = k8s_api.delete_node(name)
            if not ok:
                log.warning(
                    "supervisor.heartbeat.node_evict_failed", node=name, error=evict_err
                )
                return False
            evicted_now.append(name)
            log.info("supervisor.heartbeat.node_deleted", node=name)
            # #1541 — the slot-image mirror's local-path claim is
            # stranded like Redis's (its pod sits Pending on the dead
            # node's PV affinity), and only this re-creates it.
            owed, mirror_err = k8s_api.reclaim_stranded_mirror_storage(str(name))
            if owed:
                _mirror_claims_owed.update(owed)
                log.info(
                    "supervisor.heartbeat.mirror_storage_reclaimed",
                    node=name,
                    pvcs=sorted(owed),
                )
            if mirror_err:
                log.warning(
                    "supervisor.heartbeat.mirror_storage_reclaim_failed",
                    node=name,
                    error=mirror_err,
                )
            return True

        # #6514 — a removed node that finds itself on the list published above
        # joins again. So nobody is evicted while the list there can be older
        # than this answer; the next heartbeat tries again.
        for name in evict_names if peers_published else []:
            if name in _evicted_pending or name in _nodes_deleted:
                continue
            if _delete_replaced_node(name):
                _nodes_deleted.add(name)
        if _mirror_claims_owed:
            created, still_owed, recreate_err = k8s_api.recreate_reclaimed_claims(
                dict(_mirror_claims_owed)
            )
            _mirror_claims_owed.clear()
            _mirror_claims_owed.update(still_owed)
            if created:
                log.info("supervisor.heartbeat.mirror_storage_recreated", pvcs=created)
            if recreate_err:
                log.warning(
                    "supervisor.heartbeat.mirror_storage_recreate_failed",
                    error=recreate_err,
                    owed=sorted(still_owed),
                )
        confirmed, reasons = _etcd_evictions.tick(
            {
                n: [str(a) for a in (evict_addresses.get(n) or [])]
                for n in evict_names
                if n in _nodes_deleted and n not in _evicted_pending
            },
            # A node promoted again after its eviction is wanted: its new
            # etcd member is not a late arrival of the evicted one.
            wanted=[str(n) for n in (body_out.get("join_node_names") or [])],
        )
        with _evict_lock:  # #3020: the next heartbeat's body reads these two
            for name in confirmed:
                _evicted_pending.add(name)
                log.info("supervisor.heartbeat.node_evicted", node=name)
            for name, reason in reasons.items():
                if _evict_reasons.get(name) != reason:
                    log.info("supervisor.heartbeat.node_evict_pending", node=name, reason=reason)
            _evict_reasons.clear()
            _evict_reasons.update(reasons)
            _evicted_pending.intersection_update(set(evict_names))
        _nodes_deleted.intersection_update(set(evict_names))
        # #6703 — a replaced box that got in once more has a Node again, and k3s
        # leaves that one there when the runner takes the member out. Right after
        # etcd's answer, so it cannot be the Node of a box that was promoted since:
        # that one registers only when its member has been in etcd for a while.
        for name in _late_nodes(_etcd_evictions.no_member, log):
            _delete_replaced_node(name)

        # #590: the deleted Node strands any local-path Redis claim on it
        # (node-affine PV): the re-created replica sits Pending and its
        # missing sentinel silently halves the failover quorum, so the NEXT
        # node loss takes the whole API down. The StatefulSet recreates pod
        # and claim on a live node once the claim is gone, and the replica
        # resyncs from the master (cache/broker data; Postgres is the store
        # of record). #2404: every seed tick, not only the eviction one. The
        # names evicted THIS tick go at once (and any a failed sweep left
        # owed, while the Node list still lacks them), and on any other tick
        # a claim pinned to a node that is no longer a Node is found and
        # freed while a Redis pod is Pending. So a failed answer, a Node
        # removed another way, and an eviction a restarted supervisor never
        # saw all converge; one read of the Pending pods per tick while
        # Redis is whole.
        _reclaim_stranded_redis(evicted_now, log)

        # #1058 — the deleted Node strands the CloudNativePG instance claim
        # provisioned on it exactly as it strands Redis's, and the operator
        # does NOT reclaim it: the re-created pod sits Pending on the dead
        # node's PV affinity, Postgres runs 2 of 3 for good, and the
        # replacement member never hosts an instance. Reclaim it the way
        # the chart README says a human would — the claim, then the pod,
        # and ONLY a replica's: an instance the Cluster still names as its
        # primary is deferred to the next tick, by which time the operator
        # has failed over. Every seed tick, not only the eviction one, so a
        # deferred primary and a supervisor restart both converge; one CR
        # read per tick while Postgres is whole. The names evicted THIS
        # tick are handed in as authoritative (the Node DELETE is
        # milliseconds old and the name can still be listed), so a
        # replica's claim goes on the eviction tick itself.
        #
        # #6609 — and the claim of a copy that the database still wants is not
        # deleted before a node is free for the next one: it keeps the place.
        pg = k8s_api.reclaim_stranded_postgres_storage(
            evicted_nodes=set(evicted_now) | _stranded_pending,
            keep_place=partial(postgres_lost_copy.keep_the_place, log),
        )
        # Mutated in place rather than rebound: the module-level set is the
        # state, and a ``global`` rebinding reads as a never-read assignment
        # to a static analyser (it is read on the next tick).
        owed = _carry_stranded(_stranded_pending, evicted_now, pg)
        _stranded_pending.clear()
        _stranded_pending.update(owed)
        pg_reclaimed, pg_deferred, pg_err = pg.reclaimed, pg.deferred, pg.error
        if pg_reclaimed:
            log.info(
                "supervisor.heartbeat.postgres_storage_reclaimed",
                pvcs=pg_reclaimed,
                evicted=evicted_now,
                # which read decided each claim was stranded: the PV's node
                # affinity ("pv") or the scheduler's selected-node
                # annotation ("annotation", only when the PV is gone)
                affinity_source={name: pg.sources.get(name, "") for name in pg_reclaimed},
            )
        # #6439: the Jobs that filled those claims, or were still at it.
        if pg.jobs:
            log.info(
                "supervisor.heartbeat.postgres_storage_reclaimed_jobs", jobs=pg.jobs
            )
        if pg.jobs_error:
            log.warning(
                "supervisor.heartbeat.postgres_storage_reclaim_jobs_failed",
                error=pg.jobs_error,
                effect="a copy that is still wanted keeps its claims until the Job is gone",
            )
        if pg_deferred:
            log.info(
                "supervisor.heartbeat.postgres_storage_reclaim_deferred",
                instances=pg_deferred,
                reason=pg.deferred_reason,
            )
        if pg.terminating:
            log.info(
                "supervisor.heartbeat.postgres_storage_reclaim_pending",
                pvcs=pg.terminating,
                reason="deleted on an earlier tick; pvc-protection is waiting for the pod",
            )
        if pg_err:
            log.warning("supervisor.heartbeat.postgres_storage_reclaim_failed", error=pg_err)

        # #2132 — a former primary that cannot pg_rewind, or a standby whose
        # slot #2317's cap invalidated, loops for ever: no WAL archive exists
        # to restore from and CNPG never re-clones on its own. After 10
        # minutes of the same loop under the same primary the seed asks CNPG
        # for the re-clone a person would do by hand (one instance at a time,
        # never the primary).
        _reclone_stuck_postgres(log)

        _prune_literal_agent_key_history(log)

        # #590 — cluster DNS must survive a node loss. k3s's bundled
        # CoreDNS is a single replica that deterministically sits on the
        # seed and takes the k8s-default 300 s to evict, so a hard seed
        # kill silences ALL Service/pod-FQDN resolution — the api
        # readiness gate's Postgres and Redis lookups included — for
        # longer than the whole recovery budget. Re-converged every
        # heartbeat because k3s re-applies its bundled manifest (replicas
        # back to 1) on every restart.
        #
        # #750 — the reconciler now targets the HA shape only once a second
        # node exists, and reverts a single-node box to stock; applying it to
        # one node deadlocked the rollout permanently. So a "changed" here can
        # mean either direction, and the reconciler logs which. #5582 — the
        # node a demote leaves keeps its template and only its count changes.
        _dns_changed, dns_err = k8s_api.ensure_coredns_ha()
        if dns_err:
            log.warning("supervisor.heartbeat.coredns_ha_failed", error=dns_err)
        # #1718 — with a CoreDNS replica on every node, keep each node's
        # lookups on its own: a lost node's CoreDNS pod, still a ready
        # endpoint until the node reads NotReady, otherwise stalls half of
        # every other node's lookups (Redis Sentinel into TILT, the
        # supervisor's own heartbeat into EAI_AGAIN).
        _local_changed, local_err = k8s_api.ensure_kube_dns_node_local()
        if local_err:
            log.warning("supervisor.heartbeat.kube_dns_node_local_failed", error=local_err)
        # #2240: the CNPG operator IS Postgres failover, and firstboot starts
        # both its replicas on the seed while the seed is alone; preferred
        # anti-affinity never moves them. From three nodes the reconciler
        # makes the spread required (a two-replica rollout needs a third node
        # for its surge pod), and removes it again below three.
        _op_changed, op_err = k8s_api.ensure_cnpg_operator_spread()
        if op_err:
            log.warning("supervisor.heartbeat.cnpg_operator_spread_failed", error=op_err)

    # #170 Wave C2 — render the role-driven compose env. C3 will
    # consume this via ``docker compose --env-file`` to actually
    # bring services up/down; for now we just write the file so the
    # operator can inspect what the supervisor would do next.
    target = compute_target_env(role_assignment)
    # #170 Wave D follow-up — the role env file carries ONLY role-
    # scoped vars (``COMPOSE_PROFILES``, ``AGENT_GROUP``,
    # ``DNS_ENGINE``). The compose-service interpolation for static
    # appliance config (``${SPATIUMDDI_VERSION}``,
    # ``${CONTROL_PLANE_URL}``, ``${APPLIANCE_HOSTNAME}``,
    # ``${DNS_AGENT_KEY}``, ``${DOCKER_GID}``, ...) is satisfied by
    # the host's main ``/etc/spatiumddi/.env`` — see
    # ``service_lifecycle._HOST_ENV_FILE``, which is passed to
    # ``docker compose`` as an additional ``--env-file`` ahead of
    # this one. That keeps the role env file scoped to what the
    # supervisor actually decides and avoids stale duplication when
    # the host .env is upgraded out-of-band.
    env_path = cfg.state_dir / _ROLE_ENV_FILENAME
    env_write_failed = False
    try:
        env_path.parent.mkdir(parents=True, exist_ok=True)
        rendered = render_env_file(target)
        # Atomic write — partial files would confuse the compose
        # subprocess below if the supervisor crashed mid-write.
        # #555 — owner-only (0600) at creation: role-compose.env carries
        # DNS_AGENT_KEY / DHCP_AGENT_KEY bootstrap PSKs, and a plain
        # write_text lands it at the umask default (0644) before any chmod. Reuse the shared
        # O_NOFOLLOW+0600 writer.
        tmp = env_path.with_suffix(".tmp")
        appliance_state._write_owner_only(tmp, rendered)
        tmp.replace(env_path)
        log.info(
            "supervisor.heartbeat.role_env_rendered",
            profiles=target.profiles,
            env_path=str(env_path),
        )
    except OSError as exc:
        env_write_failed = True
        log.warning(
            "supervisor.heartbeat.role_env_write_failed",
            error=str(exc),
            env_path=str(env_path),
        )

    # #170 Wave D follow-up — actually run ``docker compose`` against
    # the freshly-written env file so the assigned service container
    # comes up (or comes down on de-assignment). Best-effort — on
    # failure we log + carry the failure state up to the control
    # plane in the next heartbeat's ``role_switch_state``.
    #
    # Skip the apply when nothing it would send has changed since the
    # last successful apply. The previous "fire every heartbeat" shape
    # ran ``docker compose ps`` + ``up -d`` every 60 s even during
    # steady state when nothing had changed. Each subprocess pair costs
    # ~600 ms on a 1-CPU VM (Go binary startup + arg parsing + JSON
    # formatting); 60-second cadence × 24h = ~14 minutes of wasted CPU
    # per day on a fleet that wasn't transitioning anything.
    #
    # #1203 — "nothing it would send" is the rendered role env AND the
    # image tag + chart the apply renders (``_role_apply_key``). The
    # stamp lives in the persistent state dir and is NOT reset on a
    # restart, and the role env carries no version, so a key on the env
    # alone made the first heartbeat on a new slot skip: the agents kept
    # the previous release's chart and images until a role next changed.
    # #170 Wave E follow-up — if the appliance row was deleted on the
    # control plane and we tripped the revocation threshold above
    # (well, on a prior heartbeat — the 200 path above wouldn't have
    # been reached if we were rejected now), stop touching the local
    # compose state. The cached role-compose.env is stale by
    # definition and re-applying it just keeps the supervisor sliding
    # toward a state the control plane no longer expects. The console
    # header's red Pairing line says the recovery is Re-authorize on the Fleet
    # page, or delete it there and pair again (#6738).
    lifecycle_held = approval_state.role_services_hold(cfg.state_dir) is not None
    run_lifecycle = (
        not lifecycle_held
        and not env_write_failed
        and appliance_state.detect_deployment_kind() == "appliance"
    )

    def _housekeeping() -> None:
        if run_seed_housekeeping:
            _seed_housekeeping()
        if run_lifecycle:
            _run_role_lifecycle(
                cfg.state_dir,
                target.profiles,
                rendered,
                env_path,
                force=held_until_now is not None,
            )

    # #3020 — the kube API work of this heartbeat (the seed's block above, the
    # role lifecycle) runs on the housekeeping worker; the loop waits for it at
    # most HOUSEKEEPING_WAIT_S, so a node loss's 10 s timeouts no longer hold
    # the next heartbeat back.
    if run_seed_housekeeping or run_lifecycle:
        _housekeeper.run(_housekeeping, HOUSEKEEPING_WAIT_S, log)

    # Identity unused in C2's payload but kept on the signature so
    # C2's mTLS upgrade doesn't need to thread it back in. Silence
    # the linter without adding a runtime cost.
    _ = identity

    if lifecycle_held:
        log.info("supervisor.heartbeat.lifecycle_skipped_revoked")
        return False
    return held


def _run_role_lifecycle(
    state_dir: Path,
    profiles: list[str],
    rendered: str,
    env_path: Path,
    *,
    force: bool = False,
) -> None:
    """Write the role chart (when due), THEN reconcile the node labels (#2190).

    The order is the fix. The labels used to be reconciled first, on every
    tick, so a role swap that also moved the DNS group (BIND9 in A → PowerDNS
    in B, one save) labelled the node for PowerDNS while the dns-powerdns
    DaemonSet still carried the previous chart's ``AGENT_GROUP=A``: the pod it
    started registered a new server row in A, and the agent's cached token
    kept it there after helm-controller rolled the template to B a second
    later. Now the values are written first, ``apply_role_assignment`` labels
    only what its new template can serve, and the reconcile after it — which
    still runs on every tick, to catch an out-of-band ``kubectl label`` — gates
    the same way.

    ``force`` applies even when the stamp matches: the first accepted
    heartbeat after the node was held (revoked or pending, #2808), whose
    role chart was torn down under an env the stamp still names.
    """
    global _last_watchdog_at
    apply_due, env_hash = _role_apply_due(state_dir, rendered, env_path)
    if force and not apply_due:
        log.info("supervisor.heartbeat.lifecycle_forced", reason="approved_again")
        apply_due = True
    if not apply_due:
        log.info(
            "supervisor.heartbeat.lifecycle_skipped",
            reason="env_unchanged",
            env_hash=env_hash[:12],
        )
    else:
        lifecycle = apply_role_assignment(profiles, env_path)
        log.info(
            "supervisor.heartbeat.lifecycle_applied",
            state=lifecycle.state,
            reason=lifecycle.reason,
            started=list(lifecycle.started),
            stopped=list(lifecycle.stopped),
        )
        # The state + reason are returned on the NEXT heartbeat (not
        # this one — we've already POSTed). Cache them on disk so a
        # supervisor restart doesn't lose them.
        _persist_lifecycle_state(state_dir, lifecycle.state, lifecycle.reason)
        if lifecycle.state == "ready":
            _persist_awaiting_key(state_dir, list(lifecycle.awaiting_key))
        # The runtime set just changed (or attempted to) — invalidate
        # the watchdog cache so the next heartbeat re-probes
        # immediately rather than rendering 5-min-stale health.
        _last_watchdog_at = 0.0
        # #2833 — the chart is written but its pod is not up yet: the pass
        # that is now due must read that as starting, not missing.
        watchdog.note_apply()
        # Only stamp the hash on success — a failed apply should
        # re-attempt on the next heartbeat (the failure may have
        # been transient: image pull glitch, transient port
        # conflict, etc).
        if _apply_settled(lifecycle):
            _write_last_apply_hash(state_dir, env_hash)
        elif not lifecycle.deferred:
            # #3285 — a failed apply must not leave a MATCHING stamp behind.
            # The forced path (above) applies while the stamp still names
            # this key; if that apply fails, every later tick would read
            # "env unchanged" and report the persisted failure forever.
            # Dropping the stamp makes the next heartbeat retry, as it does
            # when no stamp was ever written. A deferred apply (#1750) wrote
            # nothing and is not a failure: it keeps its semantics.
            _clear_last_apply_hash(state_dir)

    # Phase 10 wave 2 — reconcile node labels every heartbeat
    # regardless of the env-hash skip above. patch_node_labels is
    # idempotent (same-value = no-op), so the cost is one PATCH
    # per minute; the win is catching drift from out-of-band
    # ``kubectl label node`` runs or manual unlabeling without
    # waiting for the operator to flip a role.
    try:
        label_ok, label_err = reconcile_node_labels(profiles, env_path)
        if not label_ok:
            log.warning(
                "supervisor.heartbeat.labels_reconcile_failed",
                error=label_err,
            )
    except Exception as exc:  # noqa: BLE001
        log.warning("supervisor.heartbeat.labels_reconcile_crashed", error=str(exc))


_LIFECYCLE_STATE_FILE = "role-switch-state"
_AWAITING_KEY_FILE = "roles-awaiting-key.json"
_LAST_APPLY_HASH_FILE = "role-compose.env.hash"


def _apply_settled(lifecycle: LifecycleResult) -> bool:
    """Whether the heartbeat stamps the apply key after ``lifecycle``.

    Only on success: a failed apply re-attempts on the next heartbeat. #1750 —
    nor on a deferred one: a node sharing a cluster it is not a member of wrote
    nothing, and stamping the key would skip the apply once it may write again
    (a demoted node's fresh standalone cluster after ``left`` renders the same
    key its ``leaving`` did, so it would never get its own role chart)."""
    return lifecycle.state in ("ready", "idle") and not lifecycle.deferred


def _role_apply_key(rendered_env: str, env_path: Path) -> str:
    """The skip key for the role apply: everything the apply sends (#1203).

    The rendered role env plus ``role_release_fingerprint`` (the image tag and
    the chart the apply renders). Keyed on the env alone, a slot upgrade never
    changed the key, because the env carries only role-scoped values. A stamp
    written by a supervisor that keyed on the env alone never equals this key,
    so the first heartbeat after upgrading onto this code re-applies once.
    """
    material = rendered_env + role_release_fingerprint(env_path)
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def _role_apply_due(state_dir: Path, rendered_env: str, env_path: Path) -> tuple[bool, str]:
    """(whether the role apply must run on this heartbeat, its key).

    Due when the key differs from the one stamped after the last successful
    apply, or when there is no stamp."""
    key = _role_apply_key(rendered_env, env_path)
    return key != _read_last_apply_hash(state_dir), key


def _read_last_apply_hash(state_dir: Path) -> str | None:
    """Return the key (``_role_apply_key``) of the last successful
    ``apply_role_assignment``, or ``None`` on first boot / no prior
    apply / file missing. Used by the heartbeat to skip the apply
    when nothing it would send has changed."""
    path = state_dir / _LAST_APPLY_HASH_FILE
    try:
        return path.read_text(encoding="utf-8").strip() or None
    except OSError:
        return None


def _write_last_apply_hash(state_dir: Path, env_hash: str) -> None:
    """Stamp the apply key so subsequent heartbeats can skip the
    apply when nothing it would send has changed. Atomic write
    so a supervisor crash mid-flush can't leave a torn file that
    would silently skip a real divergence."""
    path = state_dir / _LAST_APPLY_HASH_FILE
    try:
        tmp = path.with_suffix(".tmp")
        tmp.write_text(env_hash + "\n", encoding="utf-8")
        tmp.replace(path)
    except OSError:
        pass


def _clear_last_apply_hash(state_dir: Path) -> None:
    """Drop the apply stamp so the next accepted heartbeat re-applies the role
    chart (#2801), whatever env it renders."""
    try:
        (state_dir / _LAST_APPLY_HASH_FILE).unlink(missing_ok=True)
    except OSError as exc:
        # Best effort: a stamp left behind only means the next apply may be
        # skipped as unchanged, which the role watchdog then re-fires.
        log.warning("supervisor.heartbeat.apply_stamp_clear_failed", error=str(exc))


def _persist_lifecycle_state(state_dir: Path, state: str, reason: str | None) -> None:
    """Write the most recent compose-lifecycle outcome to disk so the
    NEXT heartbeat reports it (this one has already left)."""
    path = state_dir / _LIFECYCLE_STATE_FILE
    payload = state
    if reason:
        payload += "\n" + reason
    try:
        tmp = path.with_suffix(".tmp")
        tmp.write_text(payload, encoding="utf-8")
        tmp.replace(path)
    except OSError:
        pass


def _persist_awaiting_key(state_dir: Path, roles: list[str]) -> None:
    """Record the roles the last successful apply held back for a missing
    agent key (#4646), so every later heartbeat reports them — the apply
    itself only runs when the role env changes."""
    path = state_dir / _AWAITING_KEY_FILE
    try:
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(sorted(roles)), encoding="utf-8")
        tmp.replace(path)
    except OSError:
        pass


def _read_awaiting_key(state_dir: Path) -> list[str] | None:
    """The persisted held-back roles; ``None`` when no apply has recorded
    them yet (or the file is unreadable), which the control plane reads as
    "not reported"."""
    try:
        data = json.loads((state_dir / _AWAITING_KEY_FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, list):
        return None
    return [r for r in data if isinstance(r, str)]


def _read_lifecycle_state(state_dir: Path) -> tuple[str | None, str | None]:
    """Read the last persisted lifecycle outcome. Returns
    ``(state, reason)`` — both ``None`` when no prior pass."""
    path = state_dir / _LIFECYCLE_STATE_FILE
    if not path.exists():
        return None, None
    try:
        body = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return None, None
    state = body[0].strip() if body else None
    reason = "\n".join(body[1:]).strip() or None if len(body) > 1 else None
    return state, reason


# #2801 — the re-register path reports the last apply's outcome with the roles
# it asks the control plane to restore.
read_lifecycle_state = _read_lifecycle_state
