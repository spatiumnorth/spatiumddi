"""Alerts — rule evaluator + delivery.

Called once per minute from a Celery beat tick (see tasks/alerts.py).
For each enabled ``AlertRule`` we:

  1. Compute the set of subjects that currently match the rule.
  2. For each newly-matching subject with no existing open event,
     open a new ``AlertEvent`` and dispatch it to the configured
     delivery channels (syslog + webhook, reusing the platform-level
     audit-forward targets).
  3. For each open event whose subject no longer matches, flip
     ``resolved_at`` to now.

The filter from ``PlatformSettings.utilization_max_prefix_*`` applies
to ``subnet_utilization`` rules so small PTP / loopback subnets can't
trip the alarm — same predicate the dashboard honours.

Domain rule types use a slightly different shape: the four match
families come from ``Domain`` row state (expiry date, drift flag,
registrar transition, dnssec transition). Two of them are
"transition-once" rules (``domain_registrar_changed`` /
``domain_dnssec_status_changed``) — the evaluator latches the
observed value into ``AlertEvent.last_observed_value`` so a single
flip fires exactly one event, and that event auto-resolves after
``_TRANSITION_AUTO_RESOLVE_DAYS`` (7 d) or when an operator marks
it resolved.
"""

from __future__ import annotations

import functools
import ipaddress
import re
import secrets
import uuid
from collections.abc import Awaitable, Callable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from datetime import UTC, datetime, timedelta
from typing import Any

import structlog
from sqlalchemy import ColumnElement, and_, distinct, func, or_, select, text, update
from sqlalchemy import inspect as sa_inspect
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import aliased
from sqlalchemy.orm.attributes import set_committed_value

from app.models.alerts import AlertEvent, AlertRule
from app.models.asn import ASN, ASNRpkiRoa
from app.models.audit import AuditLog
from app.models.bgp_looking_glass import (
    PEER_SOURCE_BMP,
    BGPLGPeer,
    BGPLGRoute,
    LookingGlassCollector,
    installed_view_clause,
)
from app.models.bgp_monitor import BGPHijackDetection, BGPTrackedPrefix
from app.models.circuit import Circuit
from app.models.dhcp import (
    DHCPLease,
    DHCPObservedResponder,
    DHCPPool,
    DHCPScope,
    DHCPServer,
    RAObservedRouter,
)
from app.models.dns import DNSServer, DNSZone
from app.models.domain import Domain
from app.models.ipam import IPAddress, IPBlock, IpMacHistory, Subnet
from app.models.metrics import DHCPMetricSample, DNSMetricSample
from app.models.network_service import NetworkService, NetworkServiceResource
from app.models.overlay import OverlayNetwork
from app.models.ownership import Site
from app.models.settings import PlatformSettings
from app.models.subnet_hold import SubnetHold
from app.models.tls_cert import (
    STATE_MISMATCH,
    STATE_UNREACHABLE,
    TLSCertTarget,
)
from app.models.vrf import VRF
from app.models.wol_schedule import (
    VERIFY_STATE_DONE,
    WolRun,
    WolRunTarget,
    WolSchedule,
)
from app.services import audit_forward, feature_modules
from app.services.agents.version_skew import (
    DIFFERS,
    control_plane_version,
    dhcp_server_skew,
    dns_server_skew,
    stamp_version_skew,
)
from app.services.bgp.hijack_monitor import (
    RPKI_INVALID,
    expected_origin_set,
    severity_for_rpki,
)
from app.services.dhcp.server_removal import REMOVAL_QUIET_FOR as DHCP_REMOVAL_QUIET_FOR
from app.services.dhcp.stats import lease_identity
from app.services.dns.server_removal import REMOVAL_QUIET_FOR
from app.services.domain_refresh import manual_refresh_only

# Aliased so it does not land in this module as a ``RULE_TYPE_*`` name:
# ``cluster_upgrade_failed`` is owned by the upgrade orchestrator and is
# deliberately not in ``RULE_TYPES`` (operators cannot create one).
from app.services.ipam.mac_history import OBSERVED_SOURCES
from app.services.ipam.new_device import TYPED_SOURCES
from app.services.ipam.renewal_blind import holds_blind_lease, seen_only_by_blind_lease
from app.services.upgrades.alerts import (
    RULE_TYPE_CLUSTER_UPGRADE_FAILED as _CLUSTER_UPGRADE_FAILED,
)
from app.services.wol_scheduler.verify import seen_since

# Stamped into ``AlertEvent.last_observed_value["resolved_by"]`` by the
# resolve endpoint (#2498); ``evaluate_all`` honours it.
MANUAL_RESOLVED_BY = "manual"

logger = structlog.get_logger(__name__)


RULE_TYPE_SUBNET_UTILIZATION = "subnet_utilization"
RULE_TYPE_SERVER_UNREACHABLE = "server_unreachable"
# ASN / RPKI rule types — Phase 2 of issue #85.
RULE_TYPE_ASN_HOLDER_DRIFT = "asn_holder_drift"
RULE_TYPE_ASN_WHOIS_UNREACHABLE = "asn_whois_unreachable"
RULE_TYPE_RPKI_ROA_EXPIRING = "rpki_roa_expiring"
RULE_TYPE_RPKI_ROA_EXPIRED = "rpki_roa_expired"
# BGP prefix-hijack rule types — issue #527. Backed by the
# ``bgp_hijack_detection`` latch table populated by
# ``app.tasks.bgp_hijack_poll`` (+ the optional RIS Live consumer). The
# matcher reads active (unresolved, unacknowledged) detection rows;
# per-detection severity (critical for RPKI-invalid, warning for
# RPKI-unknown) rides through as a severity override.
RULE_TYPE_BGP_PREFIX_HIJACK = "bgp_prefix_hijack"
RULE_TYPE_BGP_MORE_SPECIFIC = "bgp_more_specific_announced"
# BGP Looking Glass internal-RIB alert family — issue #566 Phase 5.
# Companion to the #527 public-table hijack monitor above: that watches
# the public routing table via RIPEstat/RIS Live, these watch the
# operator's OWN live table via the receive-only Looking Glass
# collector (bgp_lg_peer / bgp_lg_route). unexpected_origin and
# more_specific deliberately reuse the SAME BGPTrackedPrefix config
# table #527 already has (an operator's "prefixes I own + expected
# origin ASN" list, curated once at /asns/{id}/tracked-prefixes) —
# both the external and internal monitors read it.
RULE_TYPE_BGP_LG_SESSION_DOWN = "bgp_lg_session_down"
RULE_TYPE_BGP_LG_RPKI_INVALID_ROUTE = "bgp_lg_rpki_invalid_route"
RULE_TYPE_BGP_LG_UNEXPECTED_ORIGIN = "bgp_lg_unexpected_origin"
RULE_TYPE_BGP_LG_MORE_SPECIFIC = "bgp_lg_more_specific"
RULE_TYPE_BGP_LG_ROUTE_FLAP = "bgp_lg_route_flap"
RULE_TYPE_BGP_LG_MISSING_ADVERTISEMENT = "bgp_lg_missing_advertisement"
# Domain rule types — Phase 2 of issue #87.
RULE_TYPE_DOMAIN_EXPIRING = "domain_expiring"
RULE_TYPE_DOMAIN_NS_DRIFT = "domain_nameserver_drift"
RULE_TYPE_DOMAIN_REGISTRAR_CHANGED = "domain_registrar_changed"
RULE_TYPE_DOMAIN_DNSSEC_CHANGED = "domain_dnssec_status_changed"
# Circuit rule types — alerting hooks for issue #93.
RULE_TYPE_CIRCUIT_TERM_EXPIRING = "circuit_term_expiring"
RULE_TYPE_CIRCUIT_STATUS_CHANGED = "circuit_status_changed"
# Service catalog rule types — alerting hooks for issue #94.
RULE_TYPE_SERVICE_TERM_EXPIRING = "service_term_expiring"
RULE_TYPE_SERVICE_RESOURCE_ORPHANED = "service_resource_orphaned"
# Compliance change alerts — issue #105. One rule type with two
# params (``classification`` + ``change_scope``) covers every flag
# without exploding into N near-identical rule_type rows.
RULE_TYPE_COMPLIANCE_CHANGE = "compliance_change"
RULE_TYPE_AUDIT_CHAIN_BROKEN = "audit_chain_broken"
# Issue #565 — the Celery worker/beat found the DB schema behind the
# bundled Alembic head ("code deployed before migrate ran"). Subject =
# the platform (a single singleton event). Managed directly by the
# ``app.tasks.schema_check`` periodic task (like ``audit_chain_broken``
# above), not the generic evaluator — the task opens/resolves the
# event itself off the version-vs-head comparison.
RULE_TYPE_SCHEMA_BEHIND_HEAD = "schema_behind_head"
# ACME auto-renewal cannot renew a certificate whose issuance shape
# needs a person (manual DNS-01 for domains SpatiumDDI doesn't host).
# The renewal sweep (``app.tasks.acme``) skips such certs and opens an
# event against this rule instead of minting an order that can never
# succeed (#1529). Managed directly by the sweep, not the evaluator.
RULE_TYPE_ACME_MANUAL_RENEWAL = "acme_manual_renewal"
# Voice-VLAN client-count drop — issue #112 phase 2. Counts active
# DHCP leases on every subnet tagged ``subnet_role='voice'``; fires
# when the count drops below ``threshold_percent`` (reused as a raw
# count threshold for this rule type — operators set it to e.g. 10
# meaning "alert me when fewer than 10 phones are reachable").
RULE_TYPE_VOICE_LEASE_COUNT_BELOW = "voice_lease_count_below"

# Issue #183 Phase 6 — k3s server cert expiry. Subject = appliance.
# Same threshold-escalation shape as ``circuit_term_expiring`` /
# ``domain_expiring``: warning at threshold_days, escalating to
# critical as expiry approaches. Default threshold 30 d.
RULE_TYPE_K3S_API_CERT_EXPIRING = "k3s_api_cert_expiring"

# Address-space hygiene — issue #45. Fires when a subnet holds more than
# ``threshold_percent`` (re-used as a raw count) allocated IPs whose
# ``last_seen_at`` is older than ``threshold_days`` (default 90). The
# companion to the Stale-IP report: the report is the operator-driven
# drilldown, this is the passive "your hygiene is slipping" feed.
RULE_TYPE_STALE_IP_COUNT = "stale_ip_count"

# A dynamic DHCP pool whose live occupancy has reached ``threshold_percent``
# (assigned ÷ range size) OR whose free-address count has dropped below
# ``min_free_addresses``. Orthogonal to ``subnet_utilization`` — that counts
# allocated IPAM rows, this counts active DHCP leases inside the pool range,
# so a pool can be exhausted (clients failing to get a lease) while the IPAM
# subnet shows low allocated-row utilisation. Issue #339.
RULE_TYPE_DHCP_POOL_EXHAUSTION = "dhcp_pool_exhaustion"

# Issue #285 Phase 2d — fleet firewall drift. Subject = appliance. Fires
# when the control-plane-rendered firewall hash (FirewallApplyState.
# rendered_hash) hasn't been applied by the host runner (applied_hash)
# past a grace window, AND the node's last apply was a clean ``ok`` — so
# it's a genuine stall, NOT an apply error (its own ``error:*`` chip) or a
# deliberate auto-revert (``reverted`` — alarming on those would never
# resolve since applied_hash != rendered_hash permanently). Distinct from
# agent-offline: the message cross-references the supervisor's last_seen_at
# to say whether the supervisor itself is stale or just the host runner.
RULE_TYPE_FIREWALL_APPLY_STALLED = "firewall.apply_stalled"

# Issue #76 — internal cert / API-token / secret expiry. One rule spans
# multiple credential tables (supervisor mTLS certs + API tokens with an
# expiry), so the subject_type is the generic "secret" and the subject_id
# encodes the source + row id (``appliance_cert:<id>`` / ``api_token:<id>``)
# to keep each credential's event distinct. Severity escalates like the
# other ``*_expiring`` rules (threshold/4 → warning, threshold/12 →
# critical). Catches the "we forgot to rotate" 3am-page failure mode.
RULE_TYPE_SECRET_EXPIRING = "secret_expiring"

# Issue #882 — an agent reported that it could NOT apply the config we sent
# and has reverted to its last-known-good (or has nothing to revert to).
# Subject = the dns_server / dhcp_server / looking_glass_collector row.
#
# Deliberately NOT folded into ``server_unreachable``: that rule is about
# an agent we cannot hear from, and this one fires on an agent that is
# heartbeating perfectly, whose daemon is healthy, and whose answers are
# simply not the ones the operator configured. Reachability alerting is
# what makes such a divergence invisible — the server looks fine on every
# other signal, which is exactly why a revert needs its own alarm rather
# than a health check.
#
# Severity comes from the reported status, not from the rule: ``reverted``
# is a warning (serving, wrong config), ``revert_failed`` / ``no_previous``
# are critical (may not be serving at all).
RULE_TYPE_AGENT_CONFIG_REJECTED = "agent_config_rejected"

# Issue #1077 — an agent's durable push spool hit its byte cap during a
# control-plane outage and discarded its OLDEST queued batches. Subject =
# the dns_server / dhcp_server row (subject_type "agent", same prefixed id
# shape as ``agent_config_rejected``).
#
# The spool exists so an outage costs nothing; a trim is the one case where
# it did cost something, and nothing else says so — the time-series panels
# simply show a hole. Fires while the agent's reported ``last_trim_at`` is
# inside the last 24 h and auto-resolves after that (trim counters are
# cumulative, so there is no "recovered" report to key off).
#
# Severity from WHAT was trimmed: ``lease_events`` is critical, because Kea
# lease events are the only way the control plane learns about
# agent-managed leases — a trimmed one is a lease with no IPAM mirror and no
# DDNS record until the client renews (the agent's lease-snapshot backstop
# reconciles most of it, but the alarm must not assume that). Anything else
# (query / activity logs, metrics, sniffer telemetry) is a stats gap and a
# warning.
RULE_TYPE_AGENT_SPOOL_TRIMMED = "agent_spool_trimmed"
# #5941 — a DNS / DHCP agent that has stayed on another release than the
# control plane. Seeded DISABLED by migration: an older agent is often fine
# for a while, so it is information until an operator arms it.
RULE_TYPE_AGENT_VERSION_SKEW = "agent_version_skew"
_AGENT_VERSION_SKEW_DAYS = 1

# Issue #3551 — a BIND9 group's estimated named memory has reached 80 % of the
# memory limit its agents report. Under split-horizon each view that applies a
# blocklist loads its own copy of it (BIND cannot share an RPZ zone between
# views), so adding a view can OOM-loop every agent in the group. Subject =
# the dns_server_group. Warning from 80 %, critical from 100 %.
RULE_TYPE_DNS_MEMORY_PRESSURE = "dns_memory_pressure"

# Issue #1067 — an agent that is heartbeating reports that its DAEMON is not
# serving, and has been saying so for longer than a bundle normally takes to
# arrive. Subject = the dns_server / dhcp_server row.
#
# The #882 rule above is about a daemon that is UP and serving the wrong
# config; this one is about a daemon that is not up at all — a DNS agent whose
# ``named`` start was deferred because no bundle ever came (#1061 reports
# ``degraded`` with "start deferred, no bundle yet" on every heartbeat, and
# the pod restarts on its liveness probe every two minutes), or a Kea whose
# control socket the DHCP agent cannot reach. Reachability alerting cannot
# see either: the agent is talking to us perfectly. Where one rule ends and
# the other begins is ``daemon_state.is_not_serving`` — the agents echo a
# failed apply into the daemon field too, and that echo stays #882's.
#
# The grace covers a normal first boot. Every fresh member defers its daemon
# for the seconds it takes the first bundle to land, and reports ``degraded``
# meanwhile; five minutes is many poll cycles past that.
RULE_TYPE_AGENT_DAEMON_DEGRADED = "agent_daemon_degraded"
_AGENT_DAEMON_DEGRADED_GRACE = timedelta(minutes=5)

# #1111 — the control plane could not RENDER a DNS agent's config bundle.
# The mirror image of ``agent_config_rejected``: that one is the agent
# refusing what it was sent, this one is the control plane failing to
# produce it. Nothing else alarms — the agent keeps serving its last bundle,
# keeps heartbeating, and truthfully reports ``ok`` for the config it HAS —
# while the config the operator saved is live nowhere until a render
# succeeds. Severity: warning while a previous bundle is still being served,
# critical when the server has never had one.
#
# It also fires when a render never RAN: changes have waited longer than
# ``_AGENT_BUNDLE_STALL`` with no render landing (``bundle_dirty_at``). An
# OOM-killed render, a render slot left held by a dead worker, or a worker
# that does not consume the ``bundles`` queue never records a failure, so
# the failure columns alone cannot see the one condition that most needs
# seeing once the inline fallback is off.
RULE_TYPE_AGENT_BUNDLE_RENDER_FAILED = "agent_bundle_render_failed"
_AGENT_BUNDLE_STALL = timedelta(minutes=10)

# Issue #1232 — a record change an agent could not apply after every retry
# (``dns_record_op.state = 'failed'``). Nothing reported one: the database and
# the UI hold the record, the live zone does not, and the next structural
# render or agent restart is the only thing that would bring them back in
# line. Subject = the dns_server row. Fires for ops that failed within
# ``_DNS_OP_FAILED_WINDOW`` and auto-resolves after it: failed ops are never
# pruned, so "any failed op ever" would fire forever.
RULE_TYPE_DNS_RECORD_OP_FAILED = "dns_record_op_failed"
_DNS_OP_FAILED_WINDOW = timedelta(hours=24)

# Issue #2044 — two live DNS agent processes on ONE server identity (a cloned
# VM that kept its ``agent_id``, two containers sharing a state dir). The
# control plane serves only the most recent process and refuses the other's
# polls with 409 (``services.dns.agent_instance``); without that the two took
# each record op back from each other until its retries ran out. Refusing
# stops the damage but not the cause, and the refused agent serves a frozen
# config forever while heartbeating normally, so it needs an alarm. Subject =
# the dns_server row (same prefixed id as the other agent rules). Fires while
# ``agent_instance.duplicate_active`` holds — refusals for over two minutes,
# the latest in the last ten — and auto-resolves ten minutes after the other
# process stops polling.
RULE_TYPE_DNS_AGENT_DUPLICATE_INSTANCE = "dns_agent_duplicate_instance"
# Issue #3143 — the DHCP side of #2044: two live DHCP agent processes on one
# server identity (a cloned Kea VM, two containers on one state dir). Same
# rules (``services.agents.instance_ownership``), same subject shape
# (``dhcp_server:<id>``), same fire / auto-resolve windows.
RULE_TYPE_DHCP_AGENT_DUPLICATE_INSTANCE = "dhcp_agent_duplicate_instance"

# Issue #983 Phase 2 item 7 — node resource pressure from PSI (Pressure Stall
# Information), GA in Kubernetes 1.36. Subject = the node NAME (there is no DB
# row for a cluster node).
#
# This is the alarm #980 needed and nothing could raise: the appliance dropped
# relayed DHCP under CPU pressure with every dashboard green, because
# utilisation cannot distinguish a node at 70% CPU with a run queue from a
# node at 70% without one. PSI measures the thing that actually hurts — the
# share of wall-clock time tasks spent STALLED waiting for a resource.
#
# "Sustained" needs no state here, which is the neat part: the kernel already
# publishes 10 / 60 / 300-second rolling averages, so the 300 s window IS the
# sustained reading. Evaluating avg300 makes a burst and a condition different
# numbers rather than the same number seen twice.
#
# Two thresholds that deliberately do NOT share a knob:
#   * ``some`` (at least one task stalled) is compared against the rule's
#     ``threshold_percent``.
#   * ``full`` on MEMORY (every runnable task stalled) has its own fixed
#     floor. ``some`` at 20% is a busy node; ``full`` at 20% is a node that
#     spent a fifth of five minutes doing no work at all. One operator knob
#     cannot mean both, and reusing it would make whichever they tuned for
#     wrong for the other.
# CPU ``full`` is not evaluated at all: the kernel reports it as 0 at node
# level by definition, so a threshold on it could only ever be dead code.
RULE_TYPE_NODE_PRESSURE = "node_pressure"

# Issue #985 — cluster DNS (CoreDNS) degraded. Subject is the CLUSTER, not a
# node: CoreDNS is a cluster-scoped service and "which node" is already inside
# the message.
#
# We have acted on cluster DNS since #590 / #750 (``ensure_coredns_ha`` matches
# replicas and spread to the node count) and shown nothing about it, so a
# CoreDNS that is down, single-replica or co-located read as "everything
# healthy" until an unrelated pod restart failed to resolve
# ``spatium-control-spatiumddi-api.spatium.svc``.
#
# Two severities, because they are two different faults:
#   * WARNING — fewer ready replicas than ``ensure_coredns_ha`` targets, or
#     two replicas parked on the same node. Cluster DNS still answers; it just
#     will not survive losing that node (#633's failure exactly).
#   * CRITICAL — no ready replicas, or the resolve probe failed. The probe is
#     the load-bearing one: replica counts say the pods exist, the probe says
#     the path works, and a probe failure with healthy replicas points at
#     kube-proxy or the CNI rather than at CoreDNS.
RULE_TYPE_CLUSTER_DNS_DEGRADED = "cluster_dns_degraded"

# Issue #999 Part A — storage redundancy. Subject = appliance.
#
# The alarm the appliance has never had, and the reason #999 ships
# monitoring BEFORE it ships the ability to install onto a mirror: a
# mirrored root with no degraded-array alarm is a mirror that silently
# becomes a single disk. The operator pays for two disks, the array loses
# a member at 03:00, and the box keeps serving perfectly until the
# survivor dies — strictly worse than never mirroring, because it
# displaced the backup discipline they would otherwise have kept.
#
# Severity is decided per finding by ``evaluate_storage`` and keys off
# REDUNDANCY REMAINING rather than off the state string: ``2 of 3`` in a
# three-way mirror and ``1 of 2`` in a pair both report "degraded", and
# only the second has nothing left to lose. The rule's own severity is
# just the floor.
#
# Silent where the reading does not exist — a supervisor too old to
# collect storage state ships no ``storage`` key, and that is UNKNOWN,
# not a clean bill of health.
RULE_TYPE_APPLIANCE_STORAGE_DEGRADED = "appliance_storage_degraded"

# Issue #4731: per-disk SMART health and wear, reported by the supervisor
# (``cluster_health["disk_health"]``) and classified by
# ``services/appliance/disk_health``. Subject = the appliance, one event per
# node however many disks are affected. Two rules, so an operator can route
# "a disk says it is failing" (act now) apart from "a disk is nearly worn
# out" (plan a replacement): ``appliance_disk_smart_failing`` (SMART overall
# health FAILED, pending / reallocated sectors, media errors, exhausted spare
# capacity) and ``appliance_disk_wear_high`` (``threshold_percent`` of rated
# life used, default 90). Both seeded DISABLED: SMART is hardware an operator
# may not care about on a VM host, and a worn-out disk is a standing
# condition that would notify on day one of an upgrade.
RULE_TYPE_APPLIANCE_DISK_SMART_FAILING = "appliance_disk_smart_failing"
# Kept equal to ``services/appliance/disk_health.DEFAULT_WEAR_THRESHOLD``
# (a test pins it): the Fleet chip and the rule use the same default.
DEFAULT_DISK_WEAR_THRESHOLD = 90
RULE_TYPE_APPLIANCE_DISK_WEAR_HIGH = "appliance_disk_wear_high"

# Issue #2240: an appliance's ``/var`` data partition filling. Subject =
# appliance.
#
# ``/var`` holds Postgres, the container images and the logs, and every
# supervisor already reports it (``host_disk_partitions`` inside
# ``cluster_health``, #402) for the Cluster overview's node cards and the
# upgrade pre-flight. Nothing alarmed on it: a seven-node cluster loaded
# towards a million devices filled ``/var`` (23 GiB of a 40 GiB disk) to
# 88-91% on every node with every alert quiet, a few points short of the
# kubelet's eviction line.
#
# Two levels that deliberately do NOT share a knob, as in ``node_pressure``:
#   * WARNING at the rule's ``threshold_percent`` (default 80): free space or
#     grow the data disk while the node is still healthy.
#   * CRITICAL at a fixed 87%, whatever the threshold says: a few points
#     BEFORE the kubelet's eviction line, not on it. ``/var`` is ext4 with
#     the default 5% reserved for root, and the supervisor's ``used`` counts
#     that reserve as free (``blocks - bfree``), so in those terms the
#     kubelet's ``nodefs.available<5%`` (``eviction-hard`` in the appliance's
#     k3s config) and its ``image-gc-high-threshold=95`` both begin at about
#     89.8% used (the reserve is about 5.2% of the blocks ``statvfs``
#     counts). The evaluator runs every 60 s on 30 s heartbeats, so a
#     critical on that line would arrive after the first evictions; at 87% it
#     pages while there is still room to act. That line is not a tuning
#     question, so a threshold set above it does not silence it.
RULE_TYPE_APPLIANCE_DISK_USAGE = "appliance_disk_usage"

# Issue #2856: a PostgreSQL instance of the control plane's CNPG cluster that
# is not Ready, or a standby that is not streaming from the current primary.
# Subject = the instance (its pod name), since an instance has no row here
# and the pod name is what CNPG, kubectl and the Cluster screen call it.
#
# Nothing alarmed on the database. In a three-node failover drill a standby
# was not Ready for 12 minutes and standbys looped on removed WAL for more
# than 10, while CNPG reported "Cluster in healthy state" 3/3 (its readiness
# probe passes for a standby that is up but not replicating) and every alert
# stayed quiet. A standby that is not streaming is a cluster one failure away
# from losing writes it believes are replicated.
#
# The verdict is ``postgres_instances.evaluate`` — the same function behind
# the Cluster screen's database row, so the two cannot disagree. Opens after
# the condition has held for 5 minutes (a switchover or a pod restart is
# shorter), WARNING then CRITICAL at 15. The clock survives an instance
# changing finding (not Ready, then Ready but looping) because it is per
# instance, not per finding.
RULE_TYPE_POSTGRES_INSTANCE_UNHEALTHY = "postgres_instance_unhealthy"


class AlertDataUnavailable(Exception):
    """A rule could not be evaluated because its input is temporarily gone.

    Distinct from "no subjects matched", and the distinction is load-bearing:
    ``evaluate_all`` RESOLVES every open event whose subject is absent from
    this pass's matches. So a matcher that returns ``[]`` when it simply could
    not read anything closes the operator's open events, and re-opens them on
    the next successful tick — a notification flap once a minute, under
    exactly the load the rule exists to report.

    Raising this instead skips the rule for one pass, leaving open events
    open and opening nothing new. "We do not know" is not "it recovered".
    """


# Percent of wall time, averaged over 300 s, with EVERY runnable task stalled
# on memory. Fixed rather than operator-tunable in v1, same as the other
# rules' fixed windows.
_NODE_PRESSURE_FULL_CRITICAL_PCT = 1.0
_NODE_PRESSURE_RULE_NAME = "Node under sustained resource pressure"
_CLUSTER_DNS_RULE_NAME = "Cluster DNS degraded"
_APPLIANCE_STORAGE_RULE_NAME = "Appliance storage redundancy degraded"
_APPLIANCE_DISK_RULE_NAME = "Appliance data partition (/var) filling"
_APPLIANCE_DISK_SMART_RULE_NAME = "Appliance disk SMART failing"
_APPLIANCE_DISK_WEAR_RULE_NAME = "Appliance disk wear high"
# The warning threshold when the rule leaves ``threshold_percent`` NULL.
_APPLIANCE_DISK_USAGE_DEFAULT_PCT = 80
# Fixed, like ``_NODE_PRESSURE_FULL_CRITICAL_PCT``: a few points before the
# kubelet's ``nodefs.available<5%``, which begins at about 89.8% of the
# appliance's ext4 ``/var`` counted the way the supervisor reports ``used``
# (see ``RULE_TYPE_APPLIANCE_DISK_USAGE``).
_APPLIANCE_DISK_CRITICAL_PCT = 87
# A ``/var`` reading older than this says nothing about now. The upgrade
# pre-flight's own bound (``_NODE_DISK_REPORT_MAX_AGE_SECONDS``, #1234); the
# supervisor heartbeats every ~30 s.
_APPLIANCE_DISK_REPORT_MAX_AGE = timedelta(minutes=10)

# Appliance heartbeat silence (#2259). Subject = the appliance. The
# supervisor heartbeats every ~30 s; the Fleet UI greys its reported-state
# chips after ~3 missed beats (90 s), but an ALERT waits longer so a normal
# reboot / slot upgrade (30-120 s of silence) does not page anyone. Fixed
# rather than operator-tunable, same as the other infrastructure rules.
RULE_TYPE_APPLIANCE_HEARTBEAT_STALE = "appliance_heartbeat_stale"
_APPLIANCE_HEARTBEAT_STALE_AFTER = timedelta(minutes=5)
_APPLIANCE_HEARTBEAT_CRITICAL_AFTER = timedelta(minutes=30)
_APPLIANCE_HEARTBEAT_RULE_NAME = "Appliance heartbeat lost"

# #2856 — fixed, like the heartbeat rule: long enough that a switchover, a
# pod restart or a node reboot (each well under 5 min) does not page anyone.
_POSTGRES_INSTANCE_WARN_AFTER = timedelta(minutes=5)
_POSTGRES_INSTANCE_CRITICAL_AFTER = timedelta(minutes=15)
_POSTGRES_INSTANCE_RULE_NAME = "PostgreSQL instance not Ready or not streaming"


# Issue #46 — planned-decommission awareness. Subject = subnet. Fires
# when a subnet's ``decom_date`` falls within ``threshold_days`` (default
# 30). Same threshold-escalation shape as the other ``*_expiring`` rules
# (warning at threshold/4 → critical at threshold/12); a past-due decom
# date (negative days) is always critical. Catches the "we scheduled this
# segment for retirement and forgot" failure mode.
RULE_TYPE_DECOM_EXPIRING = "decom_expiring"

# Issue #43 — capacity forecasting. Subject = subnet. Fires when the
# least-squares trend of a subnet's daily utilisation history projects it to
# reach 100 % within ``threshold_days`` (default 90). Severity is the rule's
# own, so the two-tier "180 d warning / 90 d critical" setup is two rules.
RULE_TYPE_SUBNET_CAPACITY_FORECAST = "subnet_capacity_forecast"
_CAPACITY_FORECAST_DEFAULT_DAYS = 90
# Issue #4492 — a CIDR held for a future project. Subject = subnet_hold. Fires
# when an *active* hold's ``expires_at`` falls within ``threshold_days``
# (default 30), with the same escalation as the other ``*_expiring`` rules; a
# hold already past its expiry (it keeps holding until an operator releases or
# converts it) is critical. Resolves when the hold is released, converted or
# extended.
RULE_TYPE_SUBNET_HOLD_EXPIRING = "subnet_hold_expiring"

# DNS query-behaviour anomalies — issue #371. Subject = dns_server. Evaluated
# on the 60 s tick against the per-server ``dns_metric_sample`` rcode deltas
# the agents already report (no new collection). Both reuse the generic
# AlertRule int columns instead of a bespoke window column:
#   * ``dns_nxdomain_spike`` — fires when, over the trailing window, a server's
#     NXDOMAIN ratio (nxdomain ÷ queries_total) reaches ``threshold_percent``
#     AND the absolute NXDOMAIN count reaches ``min_free_addresses`` (the
#     low-traffic guard, so a server answering 3 queries / 2 NXDOMAIN doesn't
#     page). Catches DGA beacons / broken-client search-domain storms.
#   * ``dns_query_rate_spike`` — fires when the trailing window's query total
#     exceeds the prior equal-length window by ``threshold_percent`` AND clears
#     the ``min_free_addresses`` absolute floor (so tiny servers don't page on
#     a 3→9 query "300% spike"). A cold prior window counts as a spike once the
#     floor is cleared.
# The window itself is a fixed module constant (not operator-tunable in v1) —
# same approach as the firewall / transition rules' fixed grace windows.
RULE_TYPE_DNS_NXDOMAIN_SPIKE = "dns_nxdomain_spike"
RULE_TYPE_DNS_QUERY_RATE_SPIKE = "dns_query_rate_spike"
# Response Rate Limiting actively dropping (#146 Phase 3). Subject =
# dns_server. Open-while-true: fires when RateDropped summed over the window
# clears the floor, auto-resolves when the flood subsides.
RULE_TYPE_DNS_RATE_LIMIT_DROPPING = "dns_rate_limit_dropping"

# A DHCP server losing packets it never got to read (#980). Subject =
# dhcp_server. Open-while-true, same shape as the RRL rule above.
#
# This is deliberately NOT folded into ``dhcp_pool_exhaustion`` or any
# reachability check, because it is invisible to both: the server is up,
# heartbeating, has free addresses, and answers 100 % of the packets that
# reach it. The loss is in the kernel's socket buffer, on a node whose CPU
# the receive thread is not getting in time, and the only place it appears
# is the counter this rule reads. Measured on kea-dhcp4 3.0.3: a run that
# lost 9,700 datagrams that way left ``pkt4-receive-drop`` at 0 and every
# other signal green.
#
# It fires on ``socket_drop`` ONLY, never on ``receive_drop``, even though
# both are reported. ``pkt4-receive-drop`` counts packets Kea read and threw
# away *on purpose* as well as by accident: verified against kea-dhcp4 3.0.3,
# a client matching a ``DROP`` client-class — which is exactly what the
# shipped DHCP MAC blocklist renders — increments it once per blocked packet.
# Kea's HA hook drops out-of-scope queries in ``hot-standby`` the same way.
# So a rule that counted it would fire permanently, and never auto-resolve,
# on two ordinary correctly-working configurations. Deliberate policy drops
# are not loss.
#
# #2889 — it also fires on ``queue_evicted``: DHCPv4 requests Kea read and
# then evicted from its full multi-threading packet queue during a burst.
# That is the same failure one stage later (a worker that cannot keep up
# instead of a receive thread), and it is never deliberate either. Kea 3.2.1
# counts it in ``pkt4-receive-drop`` too, which the agent takes out of
# ``receive_drop`` before shipping (#6297), so it is counted once.
RULE_TYPE_DHCP_PACKETS_DROPPED = "dhcp_packets_dropped"

# Issue #4737 — one client MAC sending DHCPDISCOVERs at a rate no real client
# does, or many distinct MACs arriving through one relay in a window: a
# misbehaving device or a MAC-rotating flood that drains a pool while the
# utilisation alerts (which only fire once it is nearly full) and rogue-DHCP
# detection (which looks for unexpected servers) stay quiet. Reads the
# per-source counts the agent's opt-in DISCOVER watch ships
# (``dhcp_discover_rate``). Subject = one MAC or relay on one server. Seeded
# DISABLED: the right threshold depends on the site, and an agent that does not
# run the watch has nothing to report.
RULE_TYPE_DHCP_DISCOVER_FLOOD = "dhcp_discover_flood"

# Issue #1110 — a DHCP scope served by two or more servers that do not
# coordinate: Windows DHCP members holding it with no failover relationship
# covering it on both, over overlapping ranges; or a Windows member holding a
# scope a Kea member of the same group also serves. Each server hands out the
# same addresses to different clients, and neither reports a problem — both
# scopes look healthy, both servers answer, and the first symptom is two
# machines with one address. Subject = the group + scope CIDR (a scope held on
# Windows need not have a SpatiumDDI row). Reads the topology poll's stored
# observations through the same report the group's Windows failover panel
# shows, so the alarm and the panel cannot disagree.
RULE_TYPE_DHCP_SCOPE_UNCOORDINATED = "dhcp_scope_uncoordinated"
# #7219 — how long a Kea HA pair must serve apart before the rule says so.
_DHCP_PAIR_ALONE_GRACE = timedelta(minutes=5)

# Issue #2899 — a DHCP server group in ``direct`` socket mode (Kea raw
# sockets) behind the MetalLB DHCP relay VIP. kube-proxy keeps about one relay
# flow in N on the node announcing the VIP, whose raw socket drops the frame
# still addressed to the VIP while raw mode discards the DNATed copy, so those
# relays' clients get no address — and no counter records it (the #2889
# arrival counter excludes VIP-addressed frames on purpose). Subject = the
# group. Resolves when the group is set to ``relay`` or the VIP is cleared.
RULE_TYPE_DHCP_RELAY_VIP_DIRECT_SOCKET = "dhcp_relay_vip_direct_socket"

# Issue #2313 — a blocklist feed whose refresh has not SUCCEEDED within three
# of its own update intervals. A family filter that stopped refreshing keeps
# enforcing the list it last had (where a server renders it), and nothing else says so.
RULE_TYPE_DNS_BLOCKLIST_FEED_STALE = "dns_blocklist_feed_stale"

# Issue #2312 — a DNS pool whose members' health verdicts have not been
# refreshed within three check intervals. Serving stays fail-open (a member
# last seen healthy is still rendered), so a stopped health-check dispatcher
# leaves a dead member in the answer set with nothing else saying so.
RULE_TYPE_DNS_POOL_HEALTH_STALE = "dns_pool_health_stale"

# Issue #4732 — the receiving side of a zone transfer, per secondary server and
# zone, from what the secondary's own agent reports. ``dns_secondary_transfer_failed``
# fires once an estimated N consecutive refresh attempts have been missed;
# ``dns_secondary_zone_stale`` when no refresh has worked within a multiple of
# the SOA refresh, or the copy expires within the window. Both ship disabled.
RULE_TYPE_DNS_SECONDARY_TRANSFER_FAILED = "dns_secondary_transfer_failed"
RULE_TYPE_DNS_SECONDARY_ZONE_STALE = "dns_secondary_zone_stale"
# Issue #4736 — the delegation a zone's parent publishes (NS, glue, DS) no
# longer matches what the zone serves, or a parent nameserver is lame. One
# event per zone, from the stored scheduled-check result.
RULE_TYPE_DNS_DELEGATION_UNHEALTHY = "dns_delegation_unhealthy"

# Issue #4495 — the serving side of a zone transfer, from the primary's own
# ``xfer-out`` / ``security`` log. ``dns_transfer_refused`` fires per zone and
# client once ``threshold_percent`` (default 3) requests were refused within an
# hour; ``dns_transfer_unexpected_client`` per zone and client for a transfer
# completed in the last day to an address that is not one of the group's
# servers or a listed secondary. Both ship disabled; collection does not wait
# for them.
RULE_TYPE_DNS_TRANSFER_REFUSED = "dns_transfer_refused"
RULE_TYPE_DNS_TRANSFER_UNEXPECTED_CLIENT = "dns_transfer_unexpected_client"

# Issue #4545 — a syslog forward target that opted into the DNS query log or
# the DHCP activity log dropped entries because its collector could not keep up
# (queue cap reached, or delivery kept failing). Subject = audit_forward_target.
RULE_TYPE_LOG_FORWARD_DROPPING = "log_forward_dropping"

# Issue #1762 — a DNSSEC-signed zone on a group with more than one agent DNS
# server (BIND9 / PowerDNS / Technitium; disabled servers count — they still
# serve the bundle). Each server signs with keys it generated, so the zone is
# served with several DNSKEY sets against the one DS published at the parent,
# and validating resolvers SERVFAIL on whichever server it does not match.
# New signing and operator server-adds are refused; this rule covers what the
# control plane cannot refuse: zones signed before the rule, and an agent that
# auto-registered (``AGENT_GROUP``) into a signed group. Subject = dns_zone.
RULE_TYPE_DNSSEC_MULTI_SIGNER = "dnssec_multi_signer"

# Active IP reconciliation hygiene alerts — issue #369. Subject = ip_address.
# Reuse the on-the-wire liveness signal (IPAddress.last_seen_at) the discovery
# sweep + SNMP poll already write + the ip_mac_history observation log; no new
# collectors. The window for each is ``threshold_days`` (reused).
#   * ip_free_but_responding — an 'available' row that answered within the last
#     threshold_days (default 1). "IPAM says free, host is up."
#   * stale_reservation — a 'reserved'/'static_dhcp' row last seen > threshold_days
#     ago (default 90). The gap stale_ip_count deliberately leaves (allocated-only).
#   * unknown_mac_in_static_range — a 'reserved'/'static_dhcp' row whose
#     ip_mac_history holds a recently-observed (≤ threshold_days, default 7) MAC
#     differing from the recorded one — a squat. Typed MACs don't count (#6037).
RULE_TYPE_IP_FREE_BUT_RESPONDING = "ip_free_but_responding"
RULE_TYPE_STALE_RESERVATION = "stale_reservation"
RULE_TYPE_UNKNOWN_MAC_IN_STATIC_RANGE = "unknown_mac_in_static_range"

# Rogue DHCP server detection — issue #370. Subject = dhcp_responder. Fires on
# dhcp_observed_responder rows classified ``rogue`` (a DHCP server answering on
# a managed segment that isn't a known group member and isn't allowlisted),
# observed within ``threshold_days`` (default 1). The agent's active probe is
# opt-in, so this only has data on segments running the probe.
RULE_TYPE_ROGUE_DHCP = "rogue_dhcp"
_ROGUE_DHCP_RECENCY_DAYS = 1

# Scheduled Wake-on-LAN failed to bring hosts up — issue #596 Phase 2.
# Subject = **wol_schedule**, deliberately NOT the run: a 15-minute schedule
# would otherwise open ~96 events a day. One open event per failing schedule,
# carrying the blast-radius rollup.
#
# Fires when a schedule's LATEST finalised run (``verify_state='done'``, started
# within ``threshold_days``) left SENT hosts unconfirmed AND a fresh passive
# re-check still can't see them. That re-check is what makes the alert
# recovery-aware: as stragglers boot and some other subsystem (SNMP ARP/FDB, a
# DHCP lease, an nmap sweep) stamps ``IPAddress.last_seen_at``, the matcher stops
# matching and the shared evaluator loop auto-resolves the event — no separate
# resolve path. A clean next run, or the failing run ageing out of the window,
# resolves it too.
#
# Ad-hoc runs (``schedule_id IS NULL``) never match: they have no schedule
# subject. Their outcome lives in History + the copilot tools.
RULE_TYPE_WOL_WAKE_FAILED = "wol_wake_failed"
# How far back a failing run stays alertable. One day: a lab PC left off over a
# weekend shouldn't pin an alert open from Friday to Monday.
_WOL_WAKE_FAILED_RECENCY_DAYS = 1
# Hostnames sampled into the alert message before it collapses to "+N more".
_WOL_WAKE_FAILED_SAMPLE = 5

# Rogue IPv6 Router-Advertisement detection — issue #524. Subject = ra_router.
# Fires on ra_observed_router rows classified ``rogue`` (an RA source that
# isn't on the group's expected-router allowlist), observed within
# ``threshold_days`` (default 1). The agent's passive RA sniffer is opt-in, so
# this only has data on segments running the sniffer.
RULE_TYPE_ROGUE_RA = "rogue_ra"
_ROGUE_RA_RECENCY_DAYS = 1

# New-device (arpwatch) detection — issue #459. Subject = ip_mac_observation
# (composite ``ip_id:mac``). Fires on ip_mac_history rows classified ``new``
# and not merely typed on the address (a MAC never seen before, not allowlisted, not on the known fleet) observed
# within ``threshold_days`` (default 7). Locally-administered (randomised) MACs
# are excluded by default to avoid a reconnection storm — set the rule's
# ``classification`` to ``"all"`` to include them. Auto-resolves once the MAC is
# acknowledged / allowlisted (reclassified) or ages out of the window.
RULE_TYPE_NEW_MAC_SEEN = "new_mac_seen"
_NEW_MAC_SEEN_RECENCY_DAYS = 7

# TLS certificate monitoring — issue #118. Subject = tls_cert (one per
# tls_cert_target). ``tls_cert_expiring`` is a standard escalating-expiry
# rule (info → warning → critical as not_after nears, like domain_expiring);
# ``tls_cert_chain_invalid`` / ``tls_cert_unreachable`` are standard
# open-while-true rules; ``tls_cert_changed`` is a transition-once rule that
# latches the fingerprint pair and auto-resolves after the window.
RULE_TYPE_TLS_CERT_EXPIRING = "tls_cert_expiring"
RULE_TYPE_TLS_CERT_CHAIN_INVALID = "tls_cert_chain_invalid"
RULE_TYPE_TLS_CERT_UNREACHABLE = "tls_cert_unreachable"
RULE_TYPE_TLS_CERT_CHANGED = "tls_cert_changed"
# Cert-rotation deviation (#118 Phase 3) — the issuing CA changed (a
# normally-ACME cert coming back from a different issuer); transition-once.
RULE_TYPE_TLS_CERT_ISSUER_CHANGED = "tls_cert_issuer_changed"
# Scheduled Certificate Transparency watch (#4735) — a certificate newly
# logged for a watched domain by an issuer that is not on the operator's
# allow-list. Opened by ``app.services.ct_watch.engine`` (one event per
# certificate), never by ``evaluate_all``.
RULE_TYPE_CT_UNEXPECTED_CERT = "ct_unexpected_certificate"
# DNSBL / RBL reputation (#528) — recurring-condition latch: fires while a
# public-facing IP is listed on ≥1 enabled blocklist, auto-resolves when the
# sweep finds it delisted (the shared open/resolve loop handles both).
RULE_TYPE_IP_BLOCKLISTED = "ip_blocklisted"

# ``restore_drill_failed`` (issue #702) — a restore-verification drill
# replayed a target's newest archive into a scratch database and an
# assertion did not hold. Subject is the **backup target**, so a target
# failing every night holds one open event instead of opening a new one
# per drill. Deliberately matches only ``state="failed"`` (the archive
# is not restorable), never ``state="error"`` (the drill couldn't run —
# says nothing about the backup, and paging on it would train operators
# to ignore the rule). Auto-resolves when the target's next drill
# passes.
RULE_TYPE_RESTORE_DRILL_FAILED = "restore_drill_failed"

# Scheduled backups (issue #1262). Before these, a failed nightly backup
# wrote an audit row and nothing else, so on a default install it could
# fail for weeks unnoticed. Subject is the **backup target**, and only
# enabled targets with a schedule are watched. Both decided by
# ``services/backup/health.evaluate_backup_health``, shared with the
# ``get_backup_health`` copilot tool.
#   * ``backup_failed`` — the last finished run failed. Resolves on the
#     next success.
#   * ``backup_stale`` — no successful run within N scheduled runs plus a
#     grace (N = ``threshold_percent``, reused as a count, default 2). Also
#     catches the cases where nothing runs at all: beat or worker down, or
#     a run left ``in_progress`` by a dead process, which the sweep then
#     skips forever.
# A run that is genuinely in progress neither opens nor resolves either
# event, so a target that keeps failing holds one event instead of
# resolving and re-firing around every attempt.
RULE_TYPE_BACKUP_FAILED = "backup_failed"
RULE_TYPE_BACKUP_STALE = "backup_stale"

# Two-person approval (#717). A change request waiting for a second person was
# only visible to an approver who happened to open the Change Requests page.
# Subject is the **request**: one event opens when it is filed and resolves when
# it is approved, rejected, cancelled or expires, so the rule's own channels
# (syslog / webhook / SMTP) carry the "someone needs to look at this" signal.
# Silent while the ``governance.approvals`` module is off.
RULE_TYPE_CHANGE_REQUEST_PENDING = "change_request_pending"

# ``dns_tunneling_suspected`` (issue #699) — a client's DNS behaviour
# scored above the tunneling threshold in a recent hourly window.
# Subject is the **client IP**, so a host tunnelling for six hours holds
# one open event rather than six. Auto-resolves when the client's recent
# windows drop back below the threshold, which is what makes it safe to
# leave armed: a one-off spike closes itself on the next tick.
RULE_TYPE_DNS_TUNNELING = "dns_tunneling_suspected"

# ``dns_beaconing_suspected`` (issue #699) — a client queried one name
# on a metronomic cadence. Subject is the client, like tunneling.
#
# Seeded DISABLED, unlike tunneling: a health check every 30 s is
# beaconing by any timing measure and scores ~100, so on a typical
# network this rule fires on monitoring infrastructure the moment it is
# switched on. It is genuinely useful once an operator has muted their
# known pollers — which is exactly the workflow the mute feature
# provides — but arriving pre-armed would teach people to ignore it.
RULE_TYPE_DNS_BEACONING = "dns_beaconing_suspected"

# ``dns_dga_suspected`` (issue #699) — a client queried a crop of
# algorithmically-generated domain names. Subject is the client, like
# the other two.
#
# Seeded DISABLED, for a reason specific to this detection rather than
# beaconing's: the issue originally specified scoring NXDOMAIN-heavy
# clients, and the BIND9 query log carries no rcode, so the score rests
# on name plausibility alone (see ``services/dns_threat/dga.py``). That
# is a weaker basis than tunneling's four independent signals, and
# hashed-CDN / shortlink traffic shares the shape — so it wants an
# operator who has looked at their own baseline first.
RULE_TYPE_DNS_DGA = "dns_dga_suspected"
# The alerting bar lives in ``dns_threat.aggregate`` next to
# ``INTERESTING_SCORE`` so the two stay a visible pair rather than
# drifting apart in separate modules — "worth a look on a dashboard"
# and "page me at 03:00" are deliberately different bars. Resolved via
# a function-local import in the matcher below (module-level would drag
# the aggregator into every alerts import).
# Only consider windows this recent, so a finding from last week doesn't
# keep an event open after the behaviour stopped.
_DNS_TUNNEL_WINDOW = timedelta(hours=6)
# Unreachable only pages after a couple of consecutive failures so a
# single transient handshake blip doesn't fire.
_TLS_CERT_UNREACHABLE_MIN_FAILURES = 2

RULE_TYPES = frozenset(
    {
        RULE_TYPE_SUBNET_UTILIZATION,
        RULE_TYPE_SERVER_UNREACHABLE,
        RULE_TYPE_ASN_HOLDER_DRIFT,
        RULE_TYPE_ASN_WHOIS_UNREACHABLE,
        RULE_TYPE_RPKI_ROA_EXPIRING,
        RULE_TYPE_RPKI_ROA_EXPIRED,
        RULE_TYPE_BGP_PREFIX_HIJACK,
        RULE_TYPE_BGP_MORE_SPECIFIC,
        RULE_TYPE_BGP_LG_SESSION_DOWN,
        RULE_TYPE_BGP_LG_RPKI_INVALID_ROUTE,
        RULE_TYPE_BGP_LG_UNEXPECTED_ORIGIN,
        RULE_TYPE_BGP_LG_MORE_SPECIFIC,
        RULE_TYPE_BGP_LG_ROUTE_FLAP,
        RULE_TYPE_BGP_LG_MISSING_ADVERTISEMENT,
        RULE_TYPE_DOMAIN_EXPIRING,
        RULE_TYPE_DOMAIN_NS_DRIFT,
        RULE_TYPE_DOMAIN_REGISTRAR_CHANGED,
        RULE_TYPE_DOMAIN_DNSSEC_CHANGED,
        RULE_TYPE_CIRCUIT_TERM_EXPIRING,
        RULE_TYPE_CIRCUIT_STATUS_CHANGED,
        RULE_TYPE_SERVICE_TERM_EXPIRING,
        RULE_TYPE_SERVICE_RESOURCE_ORPHANED,
        RULE_TYPE_COMPLIANCE_CHANGE,
        RULE_TYPE_AUDIT_CHAIN_BROKEN,
        RULE_TYPE_SCHEMA_BEHIND_HEAD,
        RULE_TYPE_ACME_MANUAL_RENEWAL,
        RULE_TYPE_VOICE_LEASE_COUNT_BELOW,
        RULE_TYPE_K3S_API_CERT_EXPIRING,
        RULE_TYPE_STALE_IP_COUNT,
        RULE_TYPE_DHCP_POOL_EXHAUSTION,
        RULE_TYPE_DHCP_PACKETS_DROPPED,
        RULE_TYPE_DHCP_DISCOVER_FLOOD,
        RULE_TYPE_FIREWALL_APPLY_STALLED,
        RULE_TYPE_SECRET_EXPIRING,
        RULE_TYPE_AGENT_CONFIG_REJECTED,
        RULE_TYPE_AGENT_SPOOL_TRIMMED,
        RULE_TYPE_AGENT_VERSION_SKEW,
        RULE_TYPE_DNS_MEMORY_PRESSURE,
        RULE_TYPE_AGENT_DAEMON_DEGRADED,
        RULE_TYPE_AGENT_BUNDLE_RENDER_FAILED,
        RULE_TYPE_DNS_RECORD_OP_FAILED,
        RULE_TYPE_DNS_AGENT_DUPLICATE_INSTANCE,
        RULE_TYPE_DHCP_AGENT_DUPLICATE_INSTANCE,
        RULE_TYPE_DHCP_SCOPE_UNCOORDINATED,
        RULE_TYPE_DHCP_RELAY_VIP_DIRECT_SOCKET,
        RULE_TYPE_DNS_BLOCKLIST_FEED_STALE,
        RULE_TYPE_DNS_POOL_HEALTH_STALE,
        RULE_TYPE_DNS_SECONDARY_TRANSFER_FAILED,
        RULE_TYPE_DNS_SECONDARY_ZONE_STALE,
        RULE_TYPE_DNS_TRANSFER_REFUSED,
        RULE_TYPE_DNS_TRANSFER_UNEXPECTED_CLIENT,
        RULE_TYPE_DNS_DELEGATION_UNHEALTHY,
        RULE_TYPE_LOG_FORWARD_DROPPING,
        RULE_TYPE_DNSSEC_MULTI_SIGNER,
        RULE_TYPE_NODE_PRESSURE,
        RULE_TYPE_CLUSTER_DNS_DEGRADED,
        RULE_TYPE_APPLIANCE_STORAGE_DEGRADED,
        RULE_TYPE_APPLIANCE_DISK_USAGE,
        RULE_TYPE_APPLIANCE_DISK_SMART_FAILING,
        RULE_TYPE_APPLIANCE_DISK_WEAR_HIGH,
        RULE_TYPE_APPLIANCE_HEARTBEAT_STALE,
        RULE_TYPE_POSTGRES_INSTANCE_UNHEALTHY,
        RULE_TYPE_DECOM_EXPIRING,
        RULE_TYPE_SUBNET_CAPACITY_FORECAST,
        RULE_TYPE_SUBNET_HOLD_EXPIRING,
        RULE_TYPE_DNS_NXDOMAIN_SPIKE,
        RULE_TYPE_DNS_QUERY_RATE_SPIKE,
        RULE_TYPE_DNS_RATE_LIMIT_DROPPING,
        RULE_TYPE_IP_FREE_BUT_RESPONDING,
        RULE_TYPE_STALE_RESERVATION,
        RULE_TYPE_UNKNOWN_MAC_IN_STATIC_RANGE,
        RULE_TYPE_ROGUE_DHCP,
        RULE_TYPE_ROGUE_RA,
        RULE_TYPE_WOL_WAKE_FAILED,
        RULE_TYPE_NEW_MAC_SEEN,
        RULE_TYPE_TLS_CERT_EXPIRING,
        RULE_TYPE_TLS_CERT_CHAIN_INVALID,
        RULE_TYPE_TLS_CERT_UNREACHABLE,
        RULE_TYPE_TLS_CERT_CHANGED,
        RULE_TYPE_TLS_CERT_ISSUER_CHANGED,
        RULE_TYPE_CT_UNEXPECTED_CERT,
        RULE_TYPE_IP_BLOCKLISTED,
        RULE_TYPE_RESTORE_DRILL_FAILED,
        RULE_TYPE_BACKUP_FAILED,
        RULE_TYPE_BACKUP_STALE,
        RULE_TYPE_CHANGE_REQUEST_PENDING,
        RULE_TYPE_DNS_TUNNELING,
        RULE_TYPE_DNS_BEACONING,
        RULE_TYPE_DNS_DGA,
    }
)

# Rule types whose AlertEvents are opened and resolved by their own task,
# not by ``evaluate_all`` — the evaluator skips them silently. Each one is a
# seeded singleton rule; without an entry here it falls through to the
# ``alert_unknown_rule_type`` warning on every 60 s tick (#1469).
_EXTERNALLY_DRIVEN_RULE_TYPES: frozenset[str] = frozenset(
    {
        # ``app.tasks.audit_chain_verify.verify_audit_chain`` (nightly + on demand).
        RULE_TYPE_AUDIT_CHAIN_BROKEN,
        # ``app.tasks.schema_check`` (#565).
        RULE_TYPE_SCHEMA_BEHIND_HEAD,
        # ``app.tasks.acme.renew_due_certificates`` (#1529).
        RULE_TYPE_ACME_MANUAL_RENEWAL,
        # ``app.services.ct_watch.engine`` via ``app.tasks.ct_watch`` (#4735).
        RULE_TYPE_CT_UNEXPECTED_CERT,
        # The rolling-upgrade orchestrator (``services/upgrades/alerts.py``).
        _CLUSTER_UPGRADE_FAILED,
    }
)

# IP-hygiene window defaults (issue #369), each reused as ``threshold_days``.
_FREE_RESPONDING_RECENCY_DAYS = 1
_STALE_RESERVATION_DAYS = 90
_SQUAT_RECENCY_DAYS = 7
# Defensive cap on per-IP hygiene events opened per tick — a badly-misconfigured
# discovery run shouldn't open thousands of AlertEvents in one 60 s pass. The
# matcher logs when it truncates (no silent cap).
_IP_HYGIENE_MAX_EVENTS = 500

# DNS query-anomaly evaluation window + defaults (issue #371). 15 min spans
# ~15 one-minute buckets / 3 five-minute buckets — long enough to smooth a
# single noisy bucket, short enough to page within a quarter hour.
_DNS_ANOMALY_WINDOW = timedelta(minutes=15)
_DNS_NXDOMAIN_RATIO_DEFAULT = 40  # % of queries that are NXDOMAIN
_DNS_NXDOMAIN_MIN_COUNT_DEFAULT = 200  # absolute NXDOMAIN floor over the window
_DNS_QUERY_RATE_SPIKE_PCT_DEFAULT = 200  # current ≥ prior × (1 + 200%) = ×3
_DNS_QUERY_RATE_MIN_DEFAULT = 1000  # absolute query floor over the window
# RRL actively-dropping floor (#146 Phase 3): RateDropped summed over the
# window must clear this to fire — a sustained drop stream means the server
# is shedding a flood, i.e. likely under attack. Below it, a few drops from
# an over-eager client are just noise.
_DNS_RATE_LIMIT_DROP_MIN_DEFAULT = 100

# DHCP packet-loss evaluation window + floor (#980). Same 15 min as the DNS
# anomaly rules, for the same reason: long enough to smooth one noisy bucket,
# short enough to page inside a quarter hour.
#
# The floor is 1 — ANY confirmed loss fires. That is deliberate and unlike
# the RRL rule's 100: RRL dropping a few responses is the feature working as
# designed, whereas a DHCP datagram the kernel discarded before the server
# could read it is never intended behaviour and always costs a client a full
# retransmit round (4 s and up). A floor of 1 is only safe because the rule
# reads ``socket_drop`` alone — see the rule-type comment for why
# ``receive_drop`` would make it fire forever on a working MAC blocklist.
# The floor is still an operator knob (``min_free_addresses``, reused as a
# raw count like the other DHCP rules) for a site that would rather hear
# about it only past a threshold.
_DHCP_PACKET_LOSS_WINDOW = timedelta(minutes=15)
_DHCP_PACKET_LOSS_MIN_DEFAULT = 1

# #4737 — ``threshold_percent`` is reused as DISCOVERs per minute from ONE MAC,
# ``min_free_addresses`` as distinct MACs through ONE relay in a window. An
# ordinary client sends a handful of DISCOVERs while it waits for an OFFER, then
# stops; 30 a minute is a device that never stops. The relay signal is off
# until the operator sets it: how many MACs a relay legitimately carries in a
# minute is a fact about the site (a lecture hall joining at 09:00).
_DHCP_DISCOVER_PER_MIN_DEFAULT = 30

# Issue #285 Phase 2d — how long a control-plane-rendered firewall hash may
# go un-applied (ok-status) before it's "stalled". Comfortably larger than
# the worst-case render→heartbeat→apply→report round-trip (1-2 heartbeats),
# so the normal one-tick lag never alarms. Anchored on a ``stalled_since``
# watermark the matcher stamps on first observation (NOT last_rendered_at,
# which the server bumps every heartbeat).
_FIREWALL_STALE_GRACE = timedelta(minutes=3)
_FIREWALL_APPLY_STALLED_RULE_NAME = "Firewall apply stalled"

# Default stale-IP alert params when the rule doesn't pin them.
_STALE_IP_DEFAULT_COUNT_THRESHOLD = 10
_STALE_IP_DEFAULT_DAYS = 90

# Compliance-change rule constants. Keep in lock-step with the
# Subnet model in ``backend/app/models/ipam.py`` — only flags that
# exist as Subnet columns can be matched. Inheritance from
# block / space is intentionally deferred (the schema doesn't carry
# the flags above subnet level today; revisit when block/space-level
# classification lands).
COMPLIANCE_CLASSIFICATIONS: frozenset[str] = frozenset(
    {"pci_scope", "hipaa_scope", "internet_facing"}
)
_CLASSIFICATION_LABEL: dict[str, str] = {
    "pci_scope": "PCI",
    "hipaa_scope": "HIPAA",
    "internet_facing": "internet-facing",
}

COMPLIANCE_CHANGE_SCOPES: frozenset[str] = frozenset({"any_change", "create", "delete"})
_COMPLIANCE_CHANGE_SCOPE_ACTIONS: dict[str, frozenset[str]] = {
    "any_change": frozenset({"create", "update", "delete"}),
    "create": frozenset({"create"}),
    "delete": frozenset({"delete"}),
}

# Compliance events are point-in-time notifications, not ongoing
# conditions. Keep them open just long enough to surface on the
# alerts dashboard, then auto-resolve.
_COMPLIANCE_CHANGE_AUTO_RESOLVE_HOURS = 24

# Cap the audit-row scan per pass — guards against a runaway backfill
# if a rule sat disabled for a long time then got flipped on. The
# watermark stops at the last row of a full batch, so the next tick
# picks up where this one left off.
_COMPLIANCE_CHANGE_SCAN_LIMIT = 1000

# Rule ids already warned about for a missing/unknown classification
# (#1580) — log once per rule per process instead of every 60 s tick.
_COMPLIANCE_UNKNOWN_CLASSIFICATION_WARNED: set[str] = set()

# Resource types in audit_log we know how to map back to a Subnet for
# classification lookup. Anything outside this set is skipped with a
# logged debug. The map values name a mapper function below.
_COMPLIANCE_RESOURCE_TYPES: frozenset[str] = frozenset({"subnet", "ip_address", "dhcp_scope"})

# Resource-kind → SQLAlchemy model for the orphan sweep. Mirrors the
# router's ``_KIND_MODEL`` map. ``overlay_network`` lit up alongside
# #95 so the sweep covers it too.
_ORPHAN_RESOURCE_MODELS: dict[str, Any] = {
    "vrf": VRF,
    "subnet": Subnet,
    "ip_block": IPBlock,
    "dns_zone": DNSZone,
    "dhcp_scope": DHCPScope,
    "circuit": Circuit,
    "site": Site,
    "overlay_network": OverlayNetwork,
}

# ``circuit_status_changed`` — destination statuses that are
# operator-noteworthy. ``active`` ↔ ``pending`` flips during
# commissioning are routine and don't fire.
_CIRCUIT_STATUS_CHANGE_DESTS: frozenset[str] = frozenset({"suspended", "decom"})

# BGP Looking Glass alert-family constants (issue #566 Phase 5).
# Fixed windows, not operator-tunable columns — same precedent as
# _FIREWALL_STALE_GRACE / _DNS_ANOMALY_WINDOW above.
#
# session_down: a peer flapping momentarily (TCP reset, brief
# reconnect) shouldn't page; only a sustained down state does. Anchored
# on BGPLGPeer.down_since, which THIS module stamps (see
# _matching_bgp_lg_session_down_subjects) — mirrors
# _FIREWALL_STALE_GRACE's stalled_since pattern exactly.
_BGP_LG_SESSION_DOWN_GRACE = timedelta(minutes=2)

# route_flap: a route counts as "flapping" once its lifetime
# withdraw-count crosses the floor AND the most recent flap was within
# this trailing window — so a route that flapped a lot long ago but has
# been stable since ages out instead of paging forever.
_BGP_LG_FLAP_WINDOW = timedelta(minutes=10)
_BGP_LG_FLAP_COUNT_DEFAULT = 5

# Defensive cap mirroring _IP_HYGIENE_MAX_EVENTS — a freshly-enabled
# rule against a large RIB shouldn't open thousands of AlertEvents in
# one 60s tick. Logs a warning when truncated (no silent cap).
_BGP_LG_MAX_EVENTS = 500

# Default consecutive-failure threshold for ``asn_whois_unreachable``.
_ASN_WHOIS_UNREACHABLE_THRESHOLD = 3

# Default expiring threshold when ``domain_expiring`` doesn't pin one.
_DEFAULT_EXPIRING_THRESHOLD_DAYS = 30

# Auto-resolve window for the two "fires once on transition" domain
# rule types (registrar / DNSSEC change). Transitions don't resolve
# themselves the way threshold-bound conditions do, so we time-box
# the open event. Operators can also manually resolve at any point.
_TRANSITION_AUTO_RESOLVE_DAYS = 7


def _prefix_len(network: str) -> tuple[int, int] | None:
    """Return (prefix_len, family) — family is 4 or 6. None on parse error."""
    try:
        net = ipaddress.ip_network(network, strict=False)
    except ValueError:
        return None
    return net.prefixlen, net.version


def _include_subnet(subnet: Subnet, settings: PlatformSettings | None) -> bool:
    """Mirror of frontend/src/lib/utilization.ts:includeInUtilization."""
    if settings is None:
        return True
    parsed = _prefix_len(str(subnet.network))
    if parsed is None:
        return True
    prefix, family = parsed
    max_prefix = (
        settings.utilization_max_prefix_ipv4
        if family == 4
        else settings.utilization_max_prefix_ipv6
    )
    return prefix <= max_prefix


# ── Resolve hysteresis for percentage-threshold rules (#2778) ───────────────
#
# A rule that opens at ``pct >= threshold`` and, in the same pass, resolves
# the moment ``pct < threshold`` re-fires and re-delivers on every crossing of
# a value that merely hovers at the line (a node GC trimming around 80%).
# ``evaluate_all`` closes every open event whose subject a pass leaves out,
# so hysteresis lives in the matcher: a subject that ALREADY has an open
# event keeps matching until it falls ``_PCT_RESOLVE_MARGIN`` points below
# the threshold. Opening is unchanged (still at the threshold), and a
# subject with no open event never gets the margin, so existing rules and
# existing open events behave as before apart from resolving a little later.
# Severity needs no hysteresis of its own: ``evaluate_all`` only ever raises
# an open event's severity, so an open critical stays critical until the event
# resolves, which happens only below the WARNING threshold minus the margin.
# A critical that dips under its own line therefore neither de-escalates nor
# re-delivers.
_PCT_RESOLVE_MARGIN = 5.0


def _pct_resolve_floor(threshold: float) -> float:
    """The value an open event must fall below to resolve.

    ``threshold - margin``, except that a threshold within one margin of
    zero would give a floor of 0% or below, which no reading is ever under
    (#3831): the alert would stay open on an empty subnet for ever. There
    the margin shrinks to half the threshold, so 0% always clears it."""
    floor = threshold - _PCT_RESOLVE_MARGIN
    return floor if floor > 0 else threshold / 2


# #3542 — a matcher that keeps an open subject only because of the margin
# appends ``_HELD_MARK`` + a note to its message. ``evaluate_all`` splits it
# off before the peak/current composition (the note is state, not a reading)
# and appends it to the stored message, so the event says it is held and the
# figure it resolves under. A pass that no longer holds the subject drops it.
# The second note is for an event that nobody can check at the moment (#7121).
_HELD_MARK = "\ue002"
_HELD_NOTE_RE = re.compile(
    r"held open(?:"
    r": under the rule's threshold but not yet below [0-9.e+-]+%; resolves below that"
    r"| until something newer than [0-9: -]+ UTC is scored)"
)


def _held_note(floor: float) -> str:
    return (
        f"{_HELD_MARK}held open: under the rule's threshold but not yet below "
        f"{floor:g}%; resolves below that"
    )


def _split_held(marked: str) -> tuple[str, str]:
    """``(message, held note)`` of a matcher's message; the note is ``""``
    when the subject is not held. Only a trailing, exact ``_held_note`` is
    split off, so a marker character inside operator- or device-supplied
    text (a subnet name, a lease hostname) never truncates the message."""
    head, sep, tail = marked.rpartition(_HELD_MARK)
    if sep and _HELD_NOTE_RE.fullmatch(tail):
        return head, tail
    return marked, ""


# ── Subject evaluation ─────────────────────────────────────────────────────


async def _open_event_texts(db: AsyncSession, rule: AlertRule) -> dict[str, list[str]]:
    """``subject_id`` → the stored texts of its unresolved event of ``rule``
    (conformity events excluded, as ``evaluate_all`` ignores them): the message
    and, for an event opened before #6350 / #6356, the peak beside it."""
    from app.models.alerts import AlertEvent  # noqa: PLC0415

    events = (
        await db.execute(
            select(AlertEvent).where(
                AlertEvent.rule_id == rule.id,
                AlertEvent.resolved_at.is_(None),
                AlertEvent.subject_type != "conformity",
            )
        )
    ).scalars()
    return {
        ev.subject_id: [ev.message, str((ev.last_observed_value or {}).get("peak_message") or "")]
        for ev in events
    }


# What can follow a level rule's sentence in a stored message: nothing, or the
# held note. A pattern ending in this cannot be matched by a subnet or pool
# name, which is printed ahead of the sentence (#6356).
_SENTENCE_END = f"(?: — {_HELD_NOTE_RE.pattern})?$"


def _worst_reading[N: float](
    texts: list[str], pattern: str, now: N, pick: Callable[[list[N]], N] = max
) -> N:
    """The worst value an open event has read, this pass's ``now`` included.

    For the rules whose message follows the latest reading and names the worst
    beside it (#6350, #6356). ``pattern`` matches that sentence in a stored
    message, its groups being the reading and the worst already named, so the
    message is the only record needed. ``pick`` is ``min`` where lower is
    worse; values are read back as the type of ``now``."""
    seen = [n for t in texts for m in re.finditer(pattern, t) for n in m.groups() if n]
    return pick([now, *map(type(now), seen)])


async def _matching_subnet_subjects(
    db: AsyncSession,
    rule: AlertRule,
    settings: PlatformSettings | None,
) -> list[tuple[str, str, str]]:
    """Return [(subject_id, display, message), ...] for a subnet_utilization rule."""
    threshold = rule.threshold_percent if rule.threshold_percent is not None else 90
    open_texts = await _open_event_texts(db, rule)
    floor = _pct_resolve_floor(float(threshold))
    res = await db.execute(select(Subnet).where(Subnet.utilization_percent >= floor))
    subnets = list(res.scalars().all())
    matches: list[tuple[str, str, str]] = []
    for s in subnets:
        if not _include_subnet(s, settings):
            continue
        pct = float(s.utilization_percent)
        if pct < threshold and str(s.id) not in open_texts:
            continue  # inside the resolve margin, but nothing open to hold (#2778)
        display = f"{s.network}" + (f" — {s.name}" if s.name else "")
        now_pct = float(f"{pct:.1f}")  # as printed, so it compares with the stored worst
        worst = _worst_reading(
            open_texts.get(str(s.id), []),
            r"utilisation (\d+\.\d)%(?:, (\d+\.\d)% at its worst)? \(threshold [0-9.]+%\)"
            r" — \d+/\d+ IPs allocated" + _SENTENCE_END,
            now_pct,
        )
        at_worst = f", {worst:.1f}% at its worst" if worst > now_pct else ""
        message = (
            f"Subnet {display} utilisation {pct:.1f}%{at_worst} "
            f"(threshold {_thr(threshold)}%) — "
            f"{s.allocated_ips}/{s.total_ips} IPs allocated"
        )
        if pct < threshold:
            message += _held_note(floor)
        matches.append((str(s.id), display, message))
    return matches


async def _matching_voice_lease_count_below_subjects(
    db: AsyncSession,
    rule: AlertRule,
) -> list[tuple[str, str, str]]:
    """Voice-VLAN subnets where active-lease count has fallen below
    ``rule.threshold_percent`` (re-used as a raw count threshold).

    Useful for catching mass-disconnect events on a phone fleet — if
    a switch / PoE upstream / SBC goes down, every phone drops its
    lease and the count plummets. Operator picks the threshold per
    deployment (typical: ~50% of expected fleet size).
    """
    threshold = int(rule.threshold_percent) if rule.threshold_percent is not None else 1
    # Voice-tagged subnets only — `subnet_role='voice'` is the gate.
    voice_subnets = list(
        (await db.execute(select(Subnet).where(Subnet.subnet_role == "voice"))).scalars().all()
    )
    if not voice_subnets:
        return []

    open_texts = await _open_event_texts(db, rule)
    # Count active leases per voice subnet: those whose IP is inside the
    # subnet CIDR (PostgreSQL's ``<<``) and whose state is 'active'. Each
    # lease once, not each row (#7248) — see ``lease_identity``.
    matches: list[tuple[str, str, str]] = []
    for s in voice_subnets:
        cidr = str(s.network) if s.network else None
        if not cidr:
            continue
        # ``<<`` is the Postgres "is contained by" operator on inet /
        # cidr types. The bind parameter is a plain string so we cast
        # it explicitly with ``::cidr`` — without the cast asyncpg
        # picks VARCHAR and Postgres rejects the operator.
        count = (
            await db.execute(
                select(func.count(distinct(lease_identity())))
                .select_from(DHCPLease)
                .join(DHCPServer, DHCPServer.id == DHCPLease.server_id)
                .where(DHCPLease.state == "active")
                .where(text("ip_address << CAST(:c AS cidr)").bindparams(c=cidr))
            )
        ).scalar_one()
        if int(count or 0) >= threshold:
            continue
        display = f"{s.network}" + (f" — {s.name}" if s.name else "")
        leases = int(count or 0)
        worst = _worst_reading(
            open_texts.get(str(s.id), []),
            r"has (\d+) active lease\(s\)(?:, (\d+) at its lowest)? \(threshold \d+\)"
            r" — possible mass-disconnect event$",
            leases,
            min,
        )
        at_worst = f", {worst} at its lowest" if worst < leases else ""
        message = (
            f"Voice subnet {display} has {leases} active lease(s){at_worst} "
            f"(threshold {_thr(threshold)}) — possible mass-disconnect event"
        )
        matches.append((str(s.id), display, message))
    return matches


async def _matching_dhcp_pool_exhaustion_subjects(
    db: AsyncSession,
    rule: AlertRule,
) -> list[tuple[str, str, str]]:
    """Dynamic DHCP pools that have hit ``threshold_percent`` occupancy OR
    dropped below ``min_free_addresses`` free addresses (issue #339).

    While an event is open the message gives the current numbers and names the
    worst ones beside them (#6356). A threshold or floor the pool was once past
    stays in the message after the reading has come back, so its worst is kept.

    Occupancy is live, from active ``DHCPLease`` rows inside the pool range
    (see :func:`app.services.dhcp.pool_occupancy.compute_pool_occupancy_batch`),
    so it works for Kea and Windows alike. Only ``pool_type='dynamic'`` pools
    are considered — excluded / reserved ranges never hand out leases. With
    neither threshold set the rule defaults to 90% occupancy so a bare
    enable still does something sensible.
    """
    from app.services.dhcp.pool_occupancy import compute_pool_occupancy_batch

    pct_threshold = rule.threshold_percent
    min_free = rule.min_free_addresses
    if pct_threshold is None and min_free is None:
        pct_threshold = 90

    pools = list(
        (await db.execute(select(DHCPPool).where(DHCPPool.pool_type == "dynamic"))).scalars().all()
    )
    if not pools:
        return []

    # Resolve scope display names in one query (pool → scope name).
    scope_ids = {p.scope_id for p in pools}
    scope_rows = (
        await db.execute(select(DHCPScope.id, DHCPScope.name).where(DHCPScope.id.in_(scope_ids)))
    ).all()
    scope_names: dict[uuid.UUID, str] = {row[0]: row[1] for row in scope_rows}

    # One batched lease query for all pools rather than one per pool (N+1).
    occ_by_pool = await compute_pool_occupancy_batch(db, pools)
    open_texts = await _open_event_texts(db, rule)
    # The end of the sentence, after the reasons.
    leased = r"; \d+/\d+ addresses leased" + _SENTENCE_END
    floor_reason = r"(\d+) free(?:, (\d+) at its lowest)? \(floor \d+\)"
    pct_reason = (
        r"(\d+\.\d)% occupied(?:, (\d+\.\d)% at its worst)? \(threshold [0-9.]+%\)"
        r"(?:, \d+ free(?:, \d+ at its lowest)? \(floor \d+\))?"
    )

    matches: list[tuple[str, str, str]] = []
    for pool in pools:
        occ = occ_by_pool[pool.id]
        if occ.total <= 0:
            continue
        held_pct = (
            pct_threshold is not None
            and occ.percent < pct_threshold
            # Open event: hold until the margin below the threshold (#2778).
            and str(pool.id) in open_texts
            and occ.percent >= _pct_resolve_floor(pct_threshold)
        )
        over_pct = pct_threshold is not None and (occ.percent >= pct_threshold or held_pct)
        under_free = min_free is not None and occ.free < min_free
        if not (over_pct or under_free):
            continue
        scope_name = scope_names.get(pool.scope_id) or ""
        pool_label = pool.name or f"{pool.start_ip}–{pool.end_ip}"
        display = pool_label + (f" ({scope_name})" if scope_name else "")
        texts = open_texts.get(str(pool.id), [])
        reasons = []
        if pct_threshold is not None:
            now_pct = float(f"{occ.percent:.1f}")
            worst_pct = _worst_reading(texts, pct_reason + leased, now_pct)
            if over_pct or worst_pct >= pct_threshold:
                at_worst = f", {worst_pct:.1f}% at its worst" if worst_pct > now_pct else ""
                reasons.append(
                    f"{occ.percent:.1f}% occupied{at_worst} (threshold {_thr(pct_threshold)}%)"
                )
        if min_free is not None:
            worst_free = _worst_reading(texts, floor_reason + leased, occ.free, min)
            if under_free or worst_free < min_free:
                at_worst = f", {worst_free} at its lowest" if worst_free < occ.free else ""
                reasons.append(f"{occ.free} free{at_worst} (floor {_thr(min_free)})")
        message = (
            f"DHCP pool {display} — {', '.join(reasons)}; "
            f"{occ.assigned}/{occ.total} addresses leased"
        )
        if held_pct and not under_free and pct_threshold is not None:
            message += _held_note(_pct_resolve_floor(pct_threshold))
        matches.append((str(pool.id), display, message))
    return matches


async def _matching_stale_ip_count_subjects(
    db: AsyncSession,
    rule: AlertRule,
) -> list[tuple[str, str, str]]:
    """Subnets holding ≥ ``threshold_percent`` (raw count) allocated IPs
    whose ``last_seen_at`` is older than ``threshold_days`` (default 90).

    Reads the same discovery (#23) liveness signal the Stale-IP report
    uses. ``include_never_seen`` is intentionally off for the alert —
    never-seen rows are noisy (often in discovery-disabled subnets), so
    the alert fires only on the high-confidence "seen, then went dark"
    signal. Operators chase the full list, including never-seen, from the
    report page.
    """
    from app.services.ipam.stale_ips import count_stale_per_subnet

    threshold = (
        int(rule.threshold_percent)
        if rule.threshold_percent is not None
        else _STALE_IP_DEFAULT_COUNT_THRESHOLD
    )
    stale_days = (
        int(rule.threshold_days) if rule.threshold_days is not None else _STALE_IP_DEFAULT_DAYS
    )
    counts = await count_stale_per_subnet(db, stale_days=stale_days, include_never_seen=False)
    over = {sid: n for sid, n in counts.items() if n >= max(1, threshold)}
    if not over:
        return []

    subnets = list(
        (await db.execute(select(Subnet).where(Subnet.id.in_(over.keys())))).scalars().all()
    )
    open_texts = await _open_event_texts(db, rule)
    matches: list[tuple[str, str, str]] = []
    for s in subnets:
        n = over[s.id]
        display = f"{s.network}" + (f" — {s.name}" if s.name else "")
        # A count taken over another number of days is not comparable, so
        # after an edit of it the worst starts again.
        worst = _worst_reading(
            open_texts.get(str(s.id), []),
            r"has (\d+) stale allocated IP\(s\)(?:, (\d+) at its worst,)? not seen on the "
            rf"wire in {stale_days}\+ days \(threshold \d+\) — review for deprecation "
            r"from the Stale-IP report$",
            n,
        )
        at_worst = f", {worst} at its worst," if worst > n else ""
        message = (
            f"Subnet {display} has {n} stale allocated IP(s){at_worst} not seen on the "
            f"wire in {_thr(stale_days)}+ days (threshold {_thr(threshold)}) — review for "
            f"deprecation from the Stale-IP report"
        )
        matches.append((str(s.id), display, message))
    return matches


async def _matching_ip_free_but_responding_subjects(
    db: AsyncSession,
    rule: AlertRule,
) -> list[tuple[str, str, str]]:
    """``available`` IPs that answered on the wire within the recency window
    (issue #369, case 1) — "IPAM says free, host is up"."""
    days = rule.threshold_days if rule.threshold_days is not None else _FREE_RESPONDING_RECENCY_DAYS
    cutoff = datetime.now(UTC) - timedelta(days=max(1, days))
    rows = (
        (
            await db.execute(
                select(IPAddress)
                .where(
                    IPAddress.status == "available",
                    IPAddress.last_seen_at.is_not(None),
                    IPAddress.last_seen_at >= cutoff,
                    # #6155 — a lease that shows no renewals being listed
                    # is not the host answering.
                    ~func.coalesce(seen_only_by_blind_lease(), False),
                )
                .limit(_IP_HYGIENE_MAX_EVENTS)
            )
        )
        .scalars()
        .all()
    )
    if len(rows) >= _IP_HYGIENE_MAX_EVENTS:
        logger.warning("ip_free_but_responding_truncated", cap=_IP_HYGIENE_MAX_EVENTS)
    matches: list[tuple[str, str, str]] = []
    for r in rows:
        via = f" via {r.last_seen_method}" if r.last_seen_method else ""
        message = (
            f"IP {r.address} is marked 'available' but answered on the wire{via} "
            f"at {r.last_seen_at.isoformat() if r.last_seen_at else '?'} (within "
            f"{_thr(days)}d) — reclaim it as allocated/discovered or investigate the host."
        )
        matches.append((str(r.id), str(r.address), message))
    return matches


async def _matching_stale_reservation_subjects(
    db: AsyncSession,
    rule: AlertRule,
) -> list[tuple[str, str, str]]:
    """``reserved`` / ``static_dhcp`` IPs not seen within ``threshold_days``
    (issue #369, case 2). The gap ``stale_ip_count`` leaves (allocated-only).
    High-confidence: requires the row to have been seen at least once."""
    days = rule.threshold_days if rule.threshold_days is not None else _STALE_RESERVATION_DAYS
    cutoff = datetime.now(UTC) - timedelta(days=max(1, days))
    rows = (
        (
            await db.execute(
                select(IPAddress)
                .where(
                    IPAddress.status.in_(("reserved", "static_dhcp")),
                    IPAddress.last_seen_at.is_not(None),
                    IPAddress.last_seen_at < cutoff,
                    # #6155 — unseen is not gone when renewals cannot be seen.
                    ~holds_blind_lease(),
                )
                .limit(_IP_HYGIENE_MAX_EVENTS)
            )
        )
        .scalars()
        .all()
    )
    if len(rows) >= _IP_HYGIENE_MAX_EVENTS:
        logger.warning("stale_reservation_truncated", cap=_IP_HYGIENE_MAX_EVENTS)
    matches: list[tuple[str, str, str]] = []
    for r in rows:
        label = str(r.address) + (f" ({r.hostname})" if r.hostname else "")
        message = (
            f"{r.status} IP {label} hasn't been seen on the wire since "
            f"{r.last_seen_at.isoformat() if r.last_seen_at else '?'} (> {_thr(days)}d) — "
            f"verify the host still exists or release the reservation."
        )
        matches.append((str(r.id), str(r.address), message))
    return matches


async def _matching_unknown_mac_in_static_range_subjects(
    db: AsyncSession,
    rule: AlertRule,
) -> list[tuple[str, str, str]]:
    """``reserved`` / ``static_dhcp`` IPs whose ip_mac_history holds a recently
    observed MAC differing from the recorded one (issue #369, case 3) — a squat.

    The discovery sweep, SNMP poll, DHCP leases and L2 sniff log every observed
    MAC into ip_mac_history (see
    services.ipam.discovery.record_mac_observation); operator-set
    ``mac_address`` is never overwritten, so a differing recent *sighting* is a
    genuine "someone else is answering on this IP" signal. The table also holds
    MACs typed on the address (#6037), which ``source`` tells apart. Rows written
    before the source was recorded all say ``sweep``.
    """
    days = rule.threshold_days if rule.threshold_days is not None else _SQUAT_RECENCY_DAYS
    cutoff = datetime.now(UTC) - timedelta(days=max(1, days))
    rows = (
        await db.execute(
            select(IPAddress, IpMacHistory.mac_address, IpMacHistory.last_seen)
            .join(IpMacHistory, IpMacHistory.ip_address_id == IPAddress.id)
            .join(Subnet, Subnet.id == IPAddress.subnet_id)  # trashed subnet drops out (#3492)
            .where(
                IPAddress.status.in_(("reserved", "static_dhcp")),
                IPAddress.mac_address.is_not(None),
                IpMacHistory.mac_address != IPAddress.mac_address,
                # A MAC typed on the address never answered (#6037).
                IpMacHistory.source.in_(OBSERVED_SOURCES),
                IpMacHistory.last_seen >= cutoff,
            )
            .limit(_IP_HYGIENE_MAX_EVENTS)
        )
    ).all()
    # One event per IP — keep the most-recent offending observation if several.
    by_ip: dict[uuid.UUID, tuple[IPAddress, str, datetime]] = {}
    for ip_row, obs_mac, obs_at in rows:
        prev = by_ip.get(ip_row.id)
        if prev is None or obs_at > prev[2]:
            by_ip[ip_row.id] = (ip_row, str(obs_mac), obs_at)
    matches: list[tuple[str, str, str]] = []
    for ip_id, (ip_row, obs_mac, obs_at) in by_ip.items():
        message = (
            f"IP {ip_row.address} ({ip_row.status}) is recorded with MAC "
            f"{ip_row.mac_address} but a different MAC {obs_mac} answered at "
            f"{obs_at.isoformat()} — possible squatter or a device that moved."
        )
        matches.append((str(ip_id), str(ip_row.address), message))
    return matches


async def _matching_rogue_dhcp_subjects(
    db: AsyncSession,
    rule: AlertRule,
) -> list[tuple[str, str, str]]:
    """dhcp_observed_responder rows classified ``rogue`` + seen within the
    recency window (issue #370). Auto-resolves once a responder stops being
    seen as rogue (operator allowlists it → reclassified, or it goes away)."""
    days = rule.threshold_days if rule.threshold_days is not None else _ROGUE_DHCP_RECENCY_DAYS
    cutoff = datetime.now(UTC) - timedelta(days=max(1, days))
    rows = (
        (
            await db.execute(
                select(DHCPObservedResponder).where(
                    DHCPObservedResponder.classification == "rogue",
                    DHCPObservedResponder.last_seen_at >= cutoff,
                )
            )
        )
        .scalars()
        .all()
    )
    matches: list[tuple[str, str, str]] = []
    for r in rows:
        display = f"{r.source_ip} (server-id {r.server_identifier})"
        offered = f", offered {r.offered_ip}" if r.offered_ip else ""
        message = (
            f"Unrecognised DHCP server answering on a managed segment: "
            f"source {r.source_ip}, server-id {r.server_identifier}"
            f"{f', MAC {r.source_mac}' if r.source_mac else ''}{offered}. "
            f"Not a known group member or allowlisted — investigate a rogue / "
            f"misconfigured DHCP server, or acknowledge it if expected."
        )
        matches.append((str(r.id), display, message))
    return matches


async def _matching_rogue_ra_subjects(
    db: AsyncSession,
    rule: AlertRule,
) -> list[tuple[str, str, str]]:
    """ra_observed_router rows classified ``rogue`` + seen within the recency
    window (issue #524). Auto-resolves once a router stops being seen as rogue
    (operator allowlists it → reclassified, or it goes away)."""
    days = rule.threshold_days if rule.threshold_days is not None else _ROGUE_RA_RECENCY_DAYS
    cutoff = datetime.now(UTC) - timedelta(days=max(1, days))
    rows = (
        (
            await db.execute(
                select(RAObservedRouter).where(
                    RAObservedRouter.classification == "rogue",
                    RAObservedRouter.last_seen_at >= cutoff,
                )
            )
        )
        .scalars()
        .all()
    )
    matches: list[tuple[str, str, str]] = []
    for r in rows:
        display = str(r.source_ip)
        prefixes = ", ".join(r.prefixes or []) or "none advertised"
        message = (
            f"Unrecognised IPv6 router advertising on a managed segment: "
            f"source {r.source_ip}"
            f"{f', MAC {r.source_mac}' if r.source_mac else ''} "
            f"(M={int(r.managed_flag)} O={int(r.other_flag)}, prefixes: {prefixes}). "
            f"Not on the RA allowlist — investigate a rogue / misconfigured "
            f"router, or acknowledge it if expected."
        )
        matches.append((str(r.id), display, message))
    return matches


async def _matching_restore_drill_failed_subjects(
    db: AsyncSession,
    rule: AlertRule,
) -> list[tuple[str, str, str]]:
    """Backup targets whose most recent finished drill failed.

    Subject is the **target**, not the drill run, so a target failing
    every night holds one open event rather than opening a fresh one
    per drill.

    Only the latest *finished* drill counts. ``running`` rows are
    skipped so a drill in flight neither opens nor resolves anything,
    and ``error`` rows are skipped so an unreachable destination
    doesn't masquerade as a bad archive — an ``error`` leaves whatever
    the previous verdict was standing, which is the honest reading:
    we still don't know any more than we did.

    Restricted to targets that are **enabled with drills scheduled**.
    The manual run-now endpoint will drill a target whose drills are
    off, so without this filter a single ad-hoc failure could open a
    critical event that nothing can ever resolve: the documented
    resolution is "the target's next drill passes", and a target with
    no schedule has no next drill. Switching drills (or the target)
    off now resolves the event on the following tick, which also gives
    operators a reachable way out.

    When the latest finished drill passes, the target stops matching
    and the shared evaluator loop auto-resolves its open event.
    """
    from app.models.backup import BackupTarget, RestoreDrill  # noqa: PLC0415

    rn = func.row_number().over(
        partition_by=RestoreDrill.target_id,
        order_by=RestoreDrill.started_at.desc(),
    )
    ranked = (
        select(
            RestoreDrill.target_id.label("target_id"),
            RestoreDrill.state.label("state"),
            RestoreDrill.filename.label("filename"),
            RestoreDrill.assertions.label("assertions"),
            RestoreDrill.finished_at.label("finished_at"),
            rn.label("rn"),
        )
        .where(RestoreDrill.state.in_(("passed", "failed")))
        .subquery()
    )
    rows = (
        await db.execute(
            select(
                ranked.c.target_id,
                ranked.c.state,
                ranked.c.filename,
                ranked.c.assertions,
                ranked.c.finished_at,
                BackupTarget.name,
            )
            .join(BackupTarget, BackupTarget.id == ranked.c.target_id)
            .where(
                ranked.c.rn == 1,
                ranked.c.state == "failed",
                BackupTarget.enabled.is_(True),
                BackupTarget.drill_enabled.is_(True),
            )
        )
    ).all()

    matches: list[tuple[str, str, str]] = []
    for target_id, _state, filename, assertions, finished_at, target_name in rows:
        failed = [
            a.get("name", "?")
            for a in (assertions or [])
            if isinstance(a, dict) and a.get("status") == "fail"
        ]
        detail = ", ".join(failed) if failed else "no assertion detail recorded"
        when = finished_at.isoformat() if finished_at is not None else "unknown time"
        # "the archive didn't survive" is the wrong story when the
        # failing check is that there IS no archive — the operator
        # would go hunting for corruption instead of finding an empty
        # destination. Branch on the actual finding.
        if "archive_available" in failed:
            message = (
                f"Restore drill FAILED for backup target '{target_name}': the "
                f"destination holds no archives to restore from (checked at "
                f"{when}). There is currently no recovery path from this "
                f"target — confirm its backups are running."
            )
        else:
            message = (
                f"Restore drill FAILED for backup target '{target_name}': the newest "
                f"archive ({filename or 'unknown'}) did not survive a test restore at "
                f"{when}. Failed checks: {detail}. This archive is not a reliable "
                f"recovery path — investigate before you need it."
            )
        matches.append((str(target_id), target_name, message))
    return matches


def _fmt_utc(dt: datetime | None) -> str:
    if dt is None:
        return "unknown time"
    return dt.astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC")


def _resolved_by_hand() -> ColumnElement[bool]:
    """Events an operator resolved whose subject has matched ever since (#2498)."""
    return and_(
        AlertEvent.resolved_at.is_not(None),
        AlertEvent.last_observed_value["resolved_by"].astext == MANUAL_RESOLVED_BY,
        AlertEvent.last_observed_value["manual_cleared"].astext.is_(None),
    )


async def _open_event_severities(db: AsyncSession, rule: AlertRule) -> dict[str, str]:
    """Open events of ``rule`` keyed by subject_id, for matchers that
    hold an event standing while their subject is in an undecided state."""
    rows = (
        (
            await db.execute(
                select(AlertEvent).where(
                    AlertEvent.rule_id == rule.id,
                    AlertEvent.resolved_at.is_(None),
                )
            )
        )
        .scalars()
        .all()
    )
    return {ev.subject_id: ev.severity for ev in rows}


async def _matching_backup_failed_subjects(
    db: AsyncSession,
    rule: AlertRule,
    now: datetime,
) -> list[tuple[str, str, str, str | None]]:
    """Watched backup targets whose last finished run failed (#1262).

    A run in progress says nothing new, so it holds an open event at its
    current severity (a no-op for the shared loop) instead of resolving
    it. Without that, a target failing every night would resolve and
    re-fire, and notify again, around every attempt.

    The message deliberately leaves out ``last_run_error``: driver errors
    can carry hosts, paths or bucket names, and alert payloads leave the
    install by syslog / webhook / SMTP.
    """
    from app.services.backup.health import evaluate_backup_health  # noqa: PLC0415

    held = await _open_event_severities(db, rule)
    matches: list[tuple[str, str, str, str | None]] = []
    for h in await evaluate_backup_health(db, now=now):
        if not h.watched:
            continue
        subject_id = str(h.target_id)
        if h.failed:
            since = (
                f"Last successful run: {_fmt_utc(h.last_success_at)}."
                if h.last_success_at is not None
                else "It has never completed a successful run."
            )
            message = (
                f"Scheduled backup FAILED for target '{h.name}' ({h.kind}): the "
                f"run started {_fmt_utc(h.last_run_at)} did not complete. {since} "
                "The error is on the Backup page and in the audit log."
            )
            matches.append((subject_id, h.name, message, None))
        elif h.last_run_status == "in_progress" and subject_id in held:
            matches.append((subject_id, h.name, "", held[subject_id]))
    return matches


async def _matching_change_request_pending_subjects(
    db: AsyncSession,
    rule: AlertRule,
) -> list[tuple[str, str, str]]:
    """Change requests still waiting for an approver (#717).

    Empty while ``governance.approvals`` is off, so installs that never turned
    the workflow on pay one cached module lookup per tick and nothing else.
    The message names the operation, the requester and the policy that matched,
    not the request's preview text: the preview can carry object names, and an
    alert payload leaves the install by syslog / webhook / SMTP.
    """
    from app.models.change_request import ChangeRequest  # noqa: PLC0415

    if not await feature_modules.is_module_enabled(db, "governance.approvals"):
        return []
    rows = (
        (
            await db.execute(
                select(ChangeRequest)
                .where(ChangeRequest.state == "pending")
                .order_by(ChangeRequest.created_at)
            )
        )
        .scalars()
        .all()
    )
    out: list[tuple[str, str, str]] = []
    for cr in rows:
        who = cr.requested_by_display or "a user"
        out.append(
            (
                str(cr.id),
                f"{cr.operation} requested by {who}",
                f"Change request awaiting approval: {cr.operation} on {cr.resource_type}, "
                f"requested by {who} ({cr.risk_reason}). A user holding the approve "
                "permission on change requests can approve or reject it on the "
                "Change Requests page.",
            )
        )
    return out


async def _matching_backup_stale_subjects(
    db: AsyncSession,
    rule: AlertRule,
    now: datetime,
) -> list[tuple[str, str, str, str | None]]:
    """Watched backup targets with no successful run within N scheduled
    runs plus the grace (#1262). N is ``threshold_percent``, reused as a
    count.

    A run that is genuinely in progress holds an open event rather than
    resolving it, same as ``backup_failed``. A run presumed dead does
    not: it counts as no run, which is the case this rule exists for.
    """
    from app.services.backup.health import (  # noqa: PLC0415
        STALE_AFTER_RUNS_DEFAULT,
        evaluate_backup_health,
    )

    runs = rule.threshold_percent or STALE_AFTER_RUNS_DEFAULT
    held = await _open_event_severities(db, rule)
    matches: list[tuple[str, str, str, str | None]] = []
    for h in await evaluate_backup_health(db, now=now, stale_after_runs=runs):
        if not h.watched:
            continue
        subject_id = str(h.target_id)
        if h.run_in_progress:
            if subject_id in held:
                matches.append((subject_id, h.name, "", held[subject_id]))
            continue
        if not h.stale:
            continue
        since = f"since {_fmt_utc(h.last_success_at)}" if h.last_success_at is not None else "ever"
        if h.run_presumed_dead:
            why = (
                f"A run has been marked in progress since {_fmt_utc(h.last_run_at)}; "
                "the process running it has most likely died, and the scheduler skips "
                "the target until it clears. Run it now from the Backup page."
            )
        elif h.failed:
            why = "The last run failed."
        else:
            due = f" (due {_fmt_utc(h.next_run_at)})" if h.next_run_at is not None else ""
            why = (
                f"The scheduled run{due} has not started. "
                "Check that the Celery worker and beat are running."
            )
        message = (
            f"Backup target '{h.name}' ({h.kind}) has had no successful run {since}, "
            f"across {_thr(runs)} scheduled run(s) ({h.schedule_cron}). {why}"
        )
        matches.append((subject_id, h.name, message, None))
    return matches


def _held_until_scored(
    matcher: Callable[[AsyncSession, AlertRule], Awaitable[list[tuple[str, str, str]]]],
) -> Callable[[AsyncSession, AlertRule], Awaitable[list[tuple[str, str, str]]]]:
    """Let a DNS threat rule keep the open events it cannot judge (#7121).

    An hour that nobody scored has no row. So these rules also find nothing
    when the rollup stands still, when query logging is off or when the DNS
    server is gone, and an event would resolve after ``_DNS_TUNNEL_WINDOW``
    although the client may go on. Until the scores are up to date again, its
    subject stays a match. The rule goes on opening events for what was scored,
    which raising :class:`AlertDataUnavailable` would stop.

    The same holds for an event that was resolved by hand: it is listed so that
    ``evaluate_all`` does not take the client for gone and open a second one.
    A muted client is not held, because somebody has looked at it. Neither is
    anything once the last scored hour was pruned.
    """

    @functools.wraps(matcher)
    async def wrapped(db: AsyncSession, rule: AlertRule) -> list[tuple[str, str, str]]:
        from app.models.dns_threat_mute import DNSThreatMute  # noqa: PLC0415
        from app.services.dns_threat.aggregate import (  # noqa: PLC0415
            is_up_to_date,
            newest_scored_hour,
        )

        # Read before the matcher does. The rollup fills a gap from the oldest
        # hour to the newest, so when this one is up to date the matcher sees
        # them all.
        scored_until = await newest_scored_hour(db)
        matches = await matcher(db, rule)
        if scored_until is None or is_up_to_date(scored_until):
            return matches

        muted = select(DNSThreatMute.client_ip).where(
            or_(DNSThreatMute.muted_until.is_(None), DNSThreatMute.muted_until > datetime.now(UTC))
        )
        judged = {sid for sid, _, _ in matches}
        judged |= {str(ip) for ip in (await db.scalars(muted)).all()}
        events = await db.scalars(
            select(AlertEvent).where(
                AlertEvent.rule_id == rule.id,
                or_(AlertEvent.resolved_at.is_(None), _resolved_by_hand()),
            )
        )
        note = (
            f"{_HELD_MARK}held open until something newer than {_fmt_utc(scored_until)} is scored"
        )
        return matches + [
            (
                ev.subject_id,
                ev.subject_display,
                f"{(ev.last_observed_value or {}).get('peak_message') or ev.message}{note}",
            )
            for ev in events
            if ev.subject_id not in judged
        ]

    return wrapped


@_held_until_scored
async def _matching_dns_tunneling_subjects(
    db: AsyncSession,
    rule: AlertRule,
) -> list[tuple[str, str, str]]:
    """Clients whose recent DNS behaviour scored as tunneling (#699).

    Subject is the **client IP**, not the window: a host tunnelling for
    six hours should hold one open event, not six. The matcher looks at
    the client's highest-scoring window inside the trailing window, so
    the event auto-resolves once the behaviour stops and the recent
    windows fall back below threshold — no bespoke resolve path.

    ``allowlisted`` windows are excluded structurally rather than by
    score: they are already scored 0, but being explicit keeps the
    intent readable when someone later tunes the threshold down.
    """
    from app.models.dns_threat import DNSClientWindow  # noqa: PLC0415
    from app.models.dns_threat_mute import DNSThreatMute  # noqa: PLC0415
    from app.services.dns_threat.aggregate import ALERTING_SCORE  # noqa: PLC0415

    threshold = rule.threshold_percent if rule.threshold_percent is not None else ALERTING_SCORE
    since = datetime.now(UTC) - _DNS_TUNNEL_WINDOW
    rows = (
        await db.execute(
            select(
                DNSClientWindow.client_ip,
                func.max(DNSClientWindow.tunnel_score).label("peak"),
                func.sum(DNSClientWindow.query_count).label("queries"),
                func.count().label("windows"),
            )
            .where(
                DNSClientWindow.window_start >= since,
                DNSClientWindow.allowlisted.is_(False),
                DNSClientWindow.tunnel_score >= threshold,
                # Operator-muted clients don't page. A host someone has
                # already reviewed and cleared shouldn't keep waking
                # people up — and without this the only way to stop it
                # is disabling the rule, which silences every OTHER
                # client too.
                DNSClientWindow.client_ip.not_in(
                    select(DNSThreatMute.client_ip).where(
                        or_(
                            DNSThreatMute.muted_until.is_(None),
                            DNSThreatMute.muted_until > datetime.now(UTC),
                        )
                    )
                ),
            )
            .group_by(DNSClientWindow.client_ip)
        )
    ).all()
    if not rows:
        return []

    # Fetch the worst window per matching client for the message detail —
    # a score with no "why" is not actionable at 03:00.
    # One statement for the worst window per matching client, instead of
    # a SELECT per client inside the 60 s tick. An operator who lowers
    # the threshold to survey their estate turns that loop into 1 + N
    # with N = every client over the threshold — hundreds of serialised
    # round-trips a minute on a busy resolver, inside evaluate_all,
    # which is also running every other rule type.
    ids = [r[0] for r in rows]
    ranked = (
        select(
            DNSClientWindow.client_ip.label("ip"),
            DNSClientWindow.top_parent.label("top_parent"),
            DNSClientWindow.tunnel_signals.label("signals"),
            func.row_number()
            .over(
                partition_by=DNSClientWindow.client_ip,
                order_by=DNSClientWindow.tunnel_score.desc(),
            )
            .label("rn"),
        )
        .where(
            DNSClientWindow.client_ip.in_(ids),
            DNSClientWindow.window_start >= since,
        )
        .subquery()
    )
    worst_by_ip = {
        str(r.ip): r for r in (await db.execute(select(ranked).where(ranked.c.rn == 1))).all()
    }

    matches: list[tuple[str, str, str]] = []
    for client_ip, peak, queries, windows in rows:
        ip = str(client_ip)
        worst = worst_by_ip.get(ip)
        top_signals = ""
        if worst is not None and worst.signals:
            top = sorted(
                (sig for sig in worst.signals if isinstance(sig, dict)),
                key=lambda sig: sig.get("contribution", 0),
                reverse=True,
            )[:2]
            top_signals = "; ".join(str(sig.get("detail", "")) for sig in top if sig.get("detail"))
        parent = worst.top_parent if worst is not None else None
        message = (
            f"DNS client {ip} scored {peak:.0f}/100 for tunneling behaviour across "
            f"{windows} hourly window(s) ({queries} queries)"
            + (f", concentrated on {parent}" if parent else "")
            + ". "
            + (f"{top_signals}. " if top_signals else "")
            + "DNS tunneling is an exfiltration path that firewalls do not see — "
            "check what this host is running before assuming it is benign."
        )
        matches.append((ip, ip, message))
    return matches


@_held_until_scored
async def _matching_dns_beaconing_subjects(
    db: AsyncSession,
    rule: AlertRule,
) -> list[tuple[str, str, str]]:
    """Clients that queried one name on a metronomic cadence (#699).

    Same subject and windowing as the tunneling matcher — the client,
    over the trailing window — so a host beaconing for hours holds one
    open event and it auto-resolves when the pattern stops. Muted
    clients are excluded for the same reason they are there: this rule
    needs the mute workflow more than tunneling does, because
    legitimate pollers score just as high as callbacks.

    The message leads with the NAME and the period, not the score. A
    monitoring agent and a C2 beacon are indistinguishable by timing,
    so the only thing that makes a finding actionable is letting the
    operator recognise their own infrastructure at a glance.
    """
    from app.models.dns_threat import DNSClientWindow  # noqa: PLC0415
    from app.models.dns_threat_mute import DNSThreatMute  # noqa: PLC0415
    from app.services.dns_threat.aggregate import (  # noqa: PLC0415
        BEACON_ALERTING_SCORE,
    )

    threshold = (
        rule.threshold_percent if rule.threshold_percent is not None else BEACON_ALERTING_SCORE
    )
    since = datetime.now(UTC) - _DNS_TUNNEL_WINDOW
    rn = func.row_number().over(
        partition_by=DNSClientWindow.client_ip,
        order_by=DNSClientWindow.beacon_score.desc(),
    )
    ranked = (
        select(
            DNSClientWindow.client_ip.label("ip"),
            DNSClientWindow.beacon_score.label("score"),
            DNSClientWindow.beacon_detail.label("detail"),
            rn.label("rn"),
        )
        .where(
            DNSClientWindow.window_start >= since,
            DNSClientWindow.beacon_score >= threshold,
            DNSClientWindow.client_ip.not_in(
                select(DNSThreatMute.client_ip).where(
                    or_(
                        DNSThreatMute.muted_until.is_(None),
                        DNSThreatMute.muted_until > datetime.now(UTC),
                    )
                )
            ),
        )
        .subquery()
    )
    rows = (await db.execute(select(ranked).where(ranked.c.rn == 1))).all()

    matches: list[tuple[str, str, str]] = []
    for r in rows:
        ip = str(r.ip)
        message = (
            f"DNS client {ip} shows periodic callback behaviour " f"({r.score:.0f}/100). {r.detail}"
        )
        matches.append((ip, ip, message))
    return matches


@_held_until_scored
async def _matching_dns_dga_subjects(
    db: AsyncSession,
    rule: AlertRule,
) -> list[tuple[str, str, str]]:
    """Clients that queried a crop of generated domain names (#699).

    Same subject and windowing as the tunneling and beaconing matchers —
    the client, over the trailing window — so a host running a DGA for
    hours holds one open event and it auto-resolves when the crop stops.
    Muted clients are excluded, as with the other two.

    The message leads with the domain count and a sample of the worst
    names rather than the score alone. "212 domains, worst
    xkqjfhwbz.com" is something an operator can act on; a bare 84 is
    not, and this detection in particular needs the evidence visible
    because hashed-CDN and shortlink traffic shares the shape.
    """
    from app.models.dns_threat import DNSClientWindow  # noqa: PLC0415
    from app.models.dns_threat_mute import DNSThreatMute  # noqa: PLC0415
    from app.services.dns_threat.aggregate import DGA_ALERTING_SCORE  # noqa: PLC0415

    threshold = rule.threshold_percent if rule.threshold_percent is not None else DGA_ALERTING_SCORE
    since = datetime.now(UTC) - _DNS_TUNNEL_WINDOW
    rn = func.row_number().over(
        partition_by=DNSClientWindow.client_ip,
        order_by=DNSClientWindow.dga_score.desc(),
    )
    ranked = (
        select(
            DNSClientWindow.client_ip.label("ip"),
            DNSClientWindow.dga_score.label("score"),
            DNSClientWindow.dga_detail.label("detail"),
            rn.label("rn"),
        )
        .where(
            DNSClientWindow.window_start >= since,
            DNSClientWindow.dga_score >= threshold,
            DNSClientWindow.client_ip.not_in(
                select(DNSThreatMute.client_ip).where(
                    or_(
                        DNSThreatMute.muted_until.is_(None),
                        DNSThreatMute.muted_until > datetime.now(UTC),
                    )
                )
            ),
        )
        .subquery()
    )
    rows = (await db.execute(select(ranked).where(ranked.c.rn == 1))).all()

    matches: list[tuple[str, str, str]] = []
    for r in rows:
        ip = str(r.ip)
        message = (
            f"DNS client {ip} queried a crop of algorithmically-generated domain "
            f"names ({r.score:.0f}/100). {r.detail}"
        )
        matches.append((ip, ip, message))
    return matches


async def _matching_wol_wake_failed_subjects(
    db: AsyncSession,
    rule: AlertRule,
) -> list[tuple[str, str, str]]:
    """Schedules whose latest finalised wake left hosts that are STILL not up.

    Subject is the **schedule**, so a 15-minute schedule that fails every fire
    holds one open event rather than opening ~96 a day.

    Per candidate schedule (``verify_enabled`` AND ``verify_alert_enabled``):

    1. Take its most recent run with ``verify_state='done'`` started inside
       ``threshold_days``. Only a finalised run is judged — a run mid-re-wake has
       not given up yet. Ad-hoc runs are excluded structurally: they carry
       ``schedule_id IS NULL`` and so belong to no schedule.
    2. Collect the SENT targets that never confirmed (``verified IS NOT TRUE`` —
       both the probed-down rows and the couldn't-probe NULL rows).
    3. **Re-check them passively, right now.** A target whose ``IPAddress`` has
       been seen since that run started has come up on its own since the verify
       gave up, so it no longer counts. A target with no IPAM row
       (``ip_address_id IS NULL``) can't be re-checked and stays counted.

    If nothing is still down, the schedule stops matching and the shared
    evaluator loop auto-resolves its open event. That re-check is the whole
    recovery story: no bespoke resolve path, and a lab PC that boots twenty
    minutes late closes its own alert on the next 60 s tick.
    """
    days = rule.threshold_days if rule.threshold_days is not None else _WOL_WAKE_FAILED_RECENCY_DAYS
    cutoff = datetime.now(UTC) - timedelta(days=max(1, days))

    schedules = (
        (
            await db.execute(
                select(WolSchedule).where(
                    WolSchedule.verify_enabled.is_(True),
                    WolSchedule.verify_alert_enabled.is_(True),
                )
            )
        )
        .scalars()
        .all()
    )
    if not schedules:
        return []
    by_id = {s.id: s for s in schedules}

    # Latest DONE run per candidate schedule, within the window, in ONE query —
    # a window function instead of a per-schedule lookup, so the query count
    # doesn't scale with the schedule count on every 60 s tick. Only the runs
    # that actually failed (``unverified_count > 0``) then get the target + seen
    # re-check below, which for a healthy fleet is zero further work.
    rn = func.row_number().over(
        partition_by=WolRun.schedule_id,
        order_by=WolRun.started_at.desc(),
    )
    ranked = (
        select(
            WolRun.id.label("run_id"),
            WolRun.schedule_id.label("schedule_id"),
            WolRun.started_at.label("started_at"),
            WolRun.sent_count.label("sent_count"),
            WolRun.unverified_count.label("unverified_count"),
            rn.label("rn"),
        )
        .where(
            WolRun.schedule_id.in_(list(by_id)),
            WolRun.verify_state == VERIFY_STATE_DONE,
            WolRun.started_at >= cutoff,
        )
        .subquery()
    )
    failing_runs = (
        await db.execute(
            select(
                ranked.c.run_id,
                ranked.c.schedule_id,
                ranked.c.started_at,
                ranked.c.sent_count,
            ).where(ranked.c.rn == 1, ranked.c.unverified_count > 0)
        )
    ).all()
    if not failing_runs:
        return []

    # All unconfirmed SENT targets across every failing run, in ONE query.
    targets_by_run: dict[Any, list[WolRunTarget]] = {}
    all_targets = (
        (
            await db.execute(
                select(WolRunTarget).where(
                    WolRunTarget.run_id.in_([r.run_id for r in failing_runs]),
                    WolRunTarget.sent.is_(True),
                    WolRunTarget.verified.is_not(True),
                )
            )
        )
        .scalars()
        .all()
    )
    for t in all_targets:
        targets_by_run.setdefault(t.run_id, []).append(t)

    matches: list[tuple[str, str, str]] = []
    for run in failing_runs:
        unconfirmed = targets_by_run.get(run.run_id, [])
        if not unconfirmed:
            continue
        # The seen re-check is per-run (each run's wake instant is its own
        # anchor), but only for the handful of runs that actually failed.
        seen = await seen_since(
            db,
            [t.ip_address_id for t in unconfirmed if t.ip_address_id is not None],
            run.started_at,
        )
        still_down = [
            t for t in unconfirmed if t.ip_address_id is None or t.ip_address_id not in seen
        ]
        if not still_down:
            continue  # every straggler has since been observed — auto-resolve

        sched = by_id[run.schedule_id]
        sample = ", ".join(
            t.address or "(no address)" for t in still_down[:_WOL_WAKE_FAILED_SAMPLE]
        )
        more = len(still_down) - _WOL_WAKE_FAILED_SAMPLE
        if more > 0:
            sample += f" (+{more} more)"
        message = (
            f"{len(still_down)} of {run.sent_count} host(s) sent a magic packet by "
            f"'{sched.name}' did not come up, and are still not visible on the "
            f"network. Re-woken up to {sched.verify_retries} time(s), verified via "
            f"'{sched.verify_method}'. Hosts: {sample}. Resolves automatically once "
            f"they are seen, or after a clean run."
        )
        matches.append((str(sched.id), sched.name, message))
    return matches


async def _matching_new_mac_seen_subjects(
    db: AsyncSession,
    rule: AlertRule,
) -> list[tuple[str, str, str]]:
    """ip_mac_history rows classified ``new`` + first seen within the recency
    window, leaving out MACs only typed on an address (#6037) (issue #459) — a MAC never seen before, not allowlisted, not on the
    known fleet. One event per ``(ip, mac)`` pair so two MACs on one IP both
    surface. Auto-resolves once acknowledged / allowlisted (reclassified) or the
    sighting ages out of the window.

    Locally-administered (randomised) MACs are excluded unless the rule's
    ``classification`` is ``"all"`` — modern phones rotate them per network and
    would otherwise storm the operator on every reconnect.
    """
    days = rule.threshold_days if rule.threshold_days is not None else _NEW_MAC_SEEN_RECENCY_DAYS
    cutoff = datetime.now(UTC) - timedelta(days=max(1, days))
    include_randomized = (rule.classification or "").lower() == "all"
    conds = [
        IpMacHistory.classification == "new",
        IpMacHistory.first_seen >= cutoff,
        IpMacHistory.source.not_in(TYPED_SOURCES),
    ]
    if not include_randomized:
        conds.append(IpMacHistory.is_randomized.is_(False))
    rows = (
        await db.execute(
            select(
                IPAddress, IpMacHistory.mac_address, IpMacHistory.first_seen, IpMacHistory.source
            )
            .join(IpMacHistory, IpMacHistory.ip_address_id == IPAddress.id)
            # Inner join so a subnet in the Trash drops its addresses (#3492).
            .join(Subnet, Subnet.id == IPAddress.subnet_id)
            .where(*conds)
            .order_by(IpMacHistory.first_seen.desc())
            .limit(_IP_HYGIENE_MAX_EVENTS)
        )
    ).all()
    matches: list[tuple[str, str, str]] = []
    for ip_row, obs_mac, first_at, source in rows:
        subject_id = f"{ip_row.id}:{obs_mac}"
        display = f"{ip_row.address} ({obs_mac})"
        message = (
            f"New device: MAC {obs_mac} first seen on {ip_row.address} at "
            f"{first_at.isoformat()} (source: {source}). Not previously known, "
            f"allowlisted, or part of the allocated fleet — acknowledge, add to "
            f"the allowlist, or block it."
        )
        matches.append((subject_id, display, message))
    return matches


async def _dns_server_names(db: AsyncSession, server_ids: list[uuid.UUID]) -> dict[uuid.UUID, str]:
    """Resolve DNS server ids → display names in one query (issue #371)."""
    if not server_ids:
        return {}
    rows = (
        await db.execute(select(DNSServer.id, DNSServer.name).where(DNSServer.id.in_(server_ids)))
    ).all()
    return {row[0]: row[1] for row in rows}


async def _matching_dns_nxdomain_spike_subjects(
    db: AsyncSession,
    rule: AlertRule,
) -> list[tuple[str, str, str]]:
    """DNS servers whose trailing-window NXDOMAIN ratio + count cross the rule
    thresholds (issue #371). Reads the per-server ``dns_metric_sample`` deltas
    the agents already report; no new collection.
    """
    ratio_threshold = (
        rule.threshold_percent
        if rule.threshold_percent is not None
        else _DNS_NXDOMAIN_RATIO_DEFAULT
    )
    min_count = (
        rule.min_free_addresses
        if rule.min_free_addresses is not None
        else _DNS_NXDOMAIN_MIN_COUNT_DEFAULT
    )
    since = datetime.now(UTC) - _DNS_ANOMALY_WINDOW
    rows = (
        await db.execute(
            select(
                DNSMetricSample.server_id,
                func.sum(DNSMetricSample.queries_total).label("q"),
                func.sum(DNSMetricSample.nxdomain).label("nx"),
            )
            .where(DNSMetricSample.bucket_at >= since)
            .group_by(DNSMetricSample.server_id)
        )
    ).all()
    if not rows:
        return []
    names = await _dns_server_names(db, [r.server_id for r in rows])
    open_texts = await _open_event_texts(db, rule)
    win_min = int(_DNS_ANOMALY_WINDOW.total_seconds() // 60)
    matches: list[tuple[str, str, str]] = []
    for r in rows:
        q = int(r.q or 0)
        nx = int(r.nx or 0)
        if nx < min_count or q <= 0:
            continue
        ratio = nx / q * 100
        if ratio < ratio_threshold:
            continue
        name = names.get(r.server_id) or str(r.server_id)
        worst = _worst_reading(
            open_texts.get(str(r.server_id), []),
            r"(\d+) NXDOMAIN responses \(\d+% of \d+ queries\) in the last \d+ min"
            r"(?:, (\d+) at its worst)?",
            nx,
        )
        at_worst = f", {worst} at its worst" if worst > nx else ""
        message = (
            f"DNS server {name} — {nx} NXDOMAIN responses ({ratio:.0f}% of {q} "
            f"queries) in the last {win_min} min{at_worst} (threshold {_thr(ratio_threshold)}% / "
            f"floor {_thr(min_count)}). Possible DGA beacon, broken client, or "
            f"mistyped-search-domain storm."
        )
        matches.append((str(r.server_id), name, message))
    return matches


async def _matching_dns_query_rate_spike_subjects(
    db: AsyncSession,
    rule: AlertRule,
) -> list[tuple[str, str, str]]:
    """DNS servers whose trailing-window query total spikes vs the prior
    equal-length window (issue #371)."""
    pct = (
        rule.threshold_percent
        if rule.threshold_percent is not None
        else _DNS_QUERY_RATE_SPIKE_PCT_DEFAULT
    )
    floor = (
        rule.min_free_addresses
        if rule.min_free_addresses is not None
        else _DNS_QUERY_RATE_MIN_DEFAULT
    )
    now = datetime.now(UTC)
    cur_since = now - _DNS_ANOMALY_WINDOW
    prev_since = now - 2 * _DNS_ANOMALY_WINDOW

    async def _sums(lower: datetime, upper: datetime | None) -> dict[uuid.UUID, int]:
        stmt = select(
            DNSMetricSample.server_id,
            func.sum(DNSMetricSample.queries_total),
        ).where(DNSMetricSample.bucket_at >= lower)
        if upper is not None:
            stmt = stmt.where(DNSMetricSample.bucket_at < upper)
        stmt = stmt.group_by(DNSMetricSample.server_id)
        return {sid: int(q or 0) for sid, q in (await db.execute(stmt)).all()}

    cur = await _sums(cur_since, None)
    if not cur:
        return []
    prev = await _sums(prev_since, cur_since)
    names = await _dns_server_names(db, list(cur.keys()))
    open_texts = await _open_event_texts(db, rule)
    win_min = int(_DNS_ANOMALY_WINDOW.total_seconds() // 60)
    matches: list[tuple[str, str, str]] = []
    for sid, q_cur in cur.items():
        if q_cur < floor:
            continue
        q_prev = prev.get(sid, 0)
        # A cold prior window: any current ≥ floor is a spike. Otherwise the
        # current window must exceed the prior by pct%.
        threshold_val = q_prev * (1 + pct / 100) if q_prev > 0 else float(floor)
        if q_cur < threshold_val:
            continue
        name = names.get(sid) or str(sid)
        worst = _worst_reading(
            open_texts.get(str(sid), []),
            r"(\d+) queries in the last \d+ min(?: \((\d+) at its worst\))?",
            q_cur,
        )
        at_worst = f" ({worst} at its worst)" if worst > q_cur else ""
        if q_prev > 0:
            message = (
                f"DNS server {name} — query-rate spike: {q_cur} queries in the "
                f"last {win_min} min{at_worst} vs {q_prev} in the prior {win_min} min "
                f"(+{(q_cur / q_prev - 1) * 100:.0f}%, threshold +{_thr(pct)}%)."
            )
        else:
            message = (
                f"DNS server {name} — {q_cur} queries in the last {win_min} min{at_worst} "
                f"from a cold prior window (floor {_thr(floor)})."
            )
        matches.append((str(sid), name, message))
    return matches


async def _matching_dns_rate_limit_dropping_subjects(
    db: AsyncSession,
    rule: AlertRule,
) -> list[tuple[str, str, str]]:
    """DNS servers whose Response Rate Limiting is actively shedding a flood
    (#146 Phase 3): RateDropped summed over the trailing window clears the
    floor. Open-while-true — auto-resolves when the flood subsides."""
    floor = (
        rule.min_free_addresses
        if rule.min_free_addresses is not None
        else _DNS_RATE_LIMIT_DROP_MIN_DEFAULT
    )
    since = datetime.now(UTC) - _DNS_ANOMALY_WINDOW
    stmt = (
        select(
            DNSMetricSample.server_id,
            func.sum(DNSMetricSample.rate_dropped).label("dropped"),
            func.sum(DNSMetricSample.rate_slipped).label("slipped"),
        )
        .where(DNSMetricSample.bucket_at >= since)
        .group_by(DNSMetricSample.server_id)
    )
    rows = (await db.execute(stmt)).all()
    hits = {sid: (int(d or 0), int(s or 0)) for sid, d, s in rows if int(d or 0) >= floor}
    if not hits:
        return []
    names = await _dns_server_names(db, list(hits.keys()))
    open_texts = await _open_event_texts(db, rule)
    win_min = int(_DNS_ANOMALY_WINDOW.total_seconds() // 60)
    matches: list[tuple[str, str, str]] = []
    for sid, (dropped, slipped) in hits.items():
        name = names.get(sid) or str(sid)
        worst = _worst_reading(
            open_texts.get(str(sid), []),
            r"dropped (\d+) responses in the last \d+ min|, (\d+) dropped at its worst",
            dropped,
        )
        at_worst = f", {worst} dropped at its worst" if worst > dropped else ""
        message = (
            f"DNS server {name} — Response Rate Limiting dropped {dropped} "
            f"responses in the last {win_min} min ({slipped} slipped/truncated){at_worst}; "
            f"the server is shedding a query flood (floor {_thr(floor)}). Investigate a "
            "possible amplification attempt or misbehaving client."
        )
        matches.append((str(sid), name, message))
    return matches


async def _matching_dhcp_discover_flood_subjects(
    db: AsyncSession,
    rule: AlertRule,
) -> list[tuple[str, str, str]]:
    """Client MACs (and relays) whose DISCOVER rate would drain a pool (#4737).

    Two signals off the readings the agent's DISCOVER watch ships. A MAC fires
    at ``threshold_percent`` DISCOVERs per minute (default
    :data:`_DHCP_DISCOVER_PER_MIN_DEFAULT`); a relay fires when it forwarded
    DISCOVERs for at least ``min_free_addresses`` distinct MACs in a window
    (off while empty -- see the default's comment).

    A reading resolves to the live scope its relay address falls in
    (:func:`app.services.dhcp.discover_rates.resolve_scope`) and is skipped,
    not alarmed on, when that scope is in the Trash or has no live dynamic
    pool: there is nothing there for the flood to exhaust, and an alert for it
    would only be noise the operator cannot act on. A direct broadcast, or a
    relay outside every scope, cannot be attributed and is reported against
    its server. Restoring the scope brings the alert back on the next
    window, because the reading was never deleted. Servers whose agent does
    not run the watch have no readings and are never mentioned.

    Open-while-true: auto-resolves once the source stops (its reading goes
    stale after :data:`app.services.dhcp.discover_rates.FRESH_SECONDS`) or
    falls under the threshold.
    """
    from app.services.dhcp import discover_rates  # noqa: PLC0415

    per_min = (
        rule.threshold_percent
        if rule.threshold_percent is not None
        else _DHCP_DISCOVER_PER_MIN_DEFAULT
    )
    relay_macs = rule.min_free_addresses
    open_texts = await _open_event_texts(db, rule)
    matches: list[tuple[str, str, str]] = []
    for reading in await discover_rates.list_readings(db):
        rate = reading.rate
        server = reading.server
        where = server.name
        if reading.match.scope is not None and reading.match.subnet is not None:
            where = f"{reading.match.subnet.network} ({reading.match.scope.name}) on {server.name}"
        if rate.kind == discover_rates.KIND_MAC:
            if reading.per_minute < per_min:
                continue
            sid = f"mac:{server.id}:{rate.subject}"
            per_now = round(reading.per_minute)
            worst = _worst_reading(
                open_texts.get(sid, []),
                r"\((\d+)/min(?:, (\d+) at its worst)?, threshold",
                per_now,
            )
            at_worst = f", {worst} at its worst" if worst > per_now else ""
            matches.append(
                (
                    sid,
                    f"{rate.subject} — {where}",
                    f"Client {rate.subject} sent {rate.discovers} DHCPDISCOVERs in "
                    f"{rate.window_seconds} s ({per_now}/min{at_worst}, threshold "
                    f"{_thr(per_min)}/min) to {where}. A real client stops once it is "
                    "offered an address; a device that does not, or one rotating its MAC, "
                    "drains the pool.",
                )
            )
        elif rate.kind == discover_rates.KIND_RELAY and relay_macs is not None:
            if (rate.distinct_macs or 0) < relay_macs:
                continue
            sid = f"relay:{server.id}:{rate.subject}"
            macs = rate.distinct_macs or 0
            worst = _worst_reading(
                open_texts.get(sid, []),
                r"for (\d+) distinct client MACs(?:, (\d+) at its worst,)? in",
                macs,
            )
            at_worst = f", {worst} at its worst," if worst > macs else ""
            matches.append(
                (
                    sid,
                    f"relay {rate.subject} — {where}",
                    f"Relay {rate.subject} forwarded DHCPDISCOVERs for {rate.distinct_macs} "
                    f"distinct client MACs{at_worst} in {rate.window_seconds} s ({rate.discovers} "
                    f"DISCOVERs, threshold {_thr(relay_macs)} MACs) to {where}. Many "
                    "MACs from one port is the signature of a MAC-rotating flood.",
                )
            )
    return matches


async def _matching_dhcp_packets_dropped_subjects(
    db: AsyncSession,
    rule: AlertRule,
) -> list[tuple[str, str, str]]:
    """DHCP servers that lost packets over the window (#980, #2889).

    Fires on ``socket_drop`` + ``queue_evicted``: packets discarded because
    Kea's receive buffer was full, so Kea never read them, and requests Kea
    read and then evicted from its full packet queue before its worker got
    to them. Both are loss nobody asked for, which is why a floor of one
    packet is reasonable. ``queue_evicted`` is Kea's ``pkt4-queue-full``
    where it has one, which also counts requests over Kea's parked-packet
    limit (an HA pair with a stalled partner). On a Kea without it, the agent derives it from three
    counters (see ``spatium_dhcp_agent.intake``), reporting only an eviction
    a second sample has confirmed, so a backlog merely in flight at one read
    does not fire it.

    **``receive_drop`` is deliberately not part of the test**, though the
    message reports it when present. Kea's ``pkt4-receive-drop`` counts
    packets it read and discarded *on purpose* as well as by accident —
    verified against kea-dhcp4 3.0.3, a client matching a ``DROP``
    client-class increments it once per packet, and a ``DROP`` class is
    exactly what the shipped DHCP MAC blocklist renders. Kea's HA hook drops
    out-of-scope queries in ``hot-standby`` the same way. Counting it would
    make this rule fire permanently, and never auto-resolve, on two ordinary
    working configurations.

    NULL is not zero. A server whose agent predates #980, or cannot read
    ``/proc/net/udp``, reports no ``socket_drop`` at all; ``SUM`` over its
    rows is NULL and the server is skipped rather than treated as loss-free.
    The same holds for ``queue_evicted`` on its own: unmeasured (no raw
    socket, a v6-only server, an older agent) contributes nothing, and a
    server with neither measured is skipped.
    Note this is tested on ``socket_drop`` specifically and not on the pair:
    ``receive_drop`` always arrives from a #980 agent, so a combined test
    would read an unmeasurable server as measured-and-clean.

    Open-while-true: auto-resolves once a window passes with less loss than
    the floor. While open the message gives the current window's numbers and,
    when an earlier pass read more, the worst loss beside them (#6350).
    """
    floor = (
        rule.min_free_addresses
        if rule.min_free_addresses is not None
        else _DHCP_PACKET_LOSS_MIN_DEFAULT
    )
    since = datetime.now(UTC) - _DHCP_PACKET_LOSS_WINDOW
    rows = (
        await db.execute(
            select(
                DHCPMetricSample.server_id,
                func.sum(DHCPMetricSample.socket_drop).label("sock"),
                func.sum(DHCPMetricSample.queue_evicted).label("evicted"),
                func.sum(DHCPMetricSample.receive_drop).label("recv"),
                func.sum(DHCPMetricSample.discover).label("disc"),
            )
            .where(DHCPMetricSample.bucket_at >= since)
            .group_by(DHCPMetricSample.server_id)
        )
    ).all()
    if not rows:
        return []

    hits: dict[uuid.UUID, tuple[int, int, int | None, int]] = {}
    for r in rows:
        if r.sock is None and r.evicted is None:
            continue  # unmeasured — skipped, not vouched for
        sock = int(r.sock or 0)
        evicted = int(r.evicted or 0)
        lost = sock + evicted
        if lost < floor or lost <= 0:
            continue
        hits[r.server_id] = (
            sock,
            evicted,
            None if r.recv is None else int(r.recv),
            int(r.disc or 0),
        )
    if not hits:
        return []

    name_rows = (
        await db.execute(
            select(DHCPServer.id, DHCPServer.name).where(DHCPServer.id.in_(list(hits.keys())))
        )
    ).all()
    names: dict[uuid.UUID, str] = {row[0]: row[1] for row in name_rows}

    open_texts = await _open_event_texts(db, rule)
    win_min = int(_DHCP_PACKET_LOSS_WINDOW.total_seconds() // 60)
    matches: list[tuple[str, str, str]] = []
    for sid, (sock, evicted, recv, disc) in hits.items():
        name = names.get(sid) or str(sid)
        lost = sock + evicted
        worst = _worst_reading(
            open_texts.get(str(sid), []),
            r"lost (\d+) packet\(s\) in the last \d+ min(?:, (\d+) at its worst)?",
            lost,
        )
        at_worst = f", {worst} at its worst" if worst > lost else ""
        if not evicted:
            # Kernel drops only — the #980 message, byte for byte, so a server
            # whose evictions are unmeasured (NULL) or measured at zero reads
            # exactly as it did before #2889.
            message = (
                f"DHCP server {name} lost {sock} packet(s) in the last {win_min} "
                f"min{at_worst}: "
                "the kernel discarded them because the server's receive buffer was "
                "full, so it never read them. Usually means the node is short of "
                f"CPU. It answered {disc} DISCOVER(s) over the same window, so every "
                "server-side counter reads healthy — the loss is upstream of them and "
                "costs each affected client a full retransmit round."
            )
        else:
            parts = []
            if sock:
                parts.append(
                    f"{sock} discarded by the kernel because the server's receive "
                    "buffer was full, so it never read them"
                )
            # #6297 — ``pkt4-queue-full`` also counts Kea's parked-packet
            # limit, which an HA pair reaches when its partner stalls, so the
            # message must not name the queue and the CPU as the only cause.
            parts.append(
                f"{evicted} read and then evicted from the server's full packet "
                "queue during a burst, before its worker reached them (on an HA "
                "pair this can also be requests thrown away because too many were "
                "already waiting for the partner to take a lease update)"
            )
            message = (
                f"DHCP server {name} lost {lost} packet(s) in the last "
                f"{win_min} min{at_worst}: {'; '.join(parts)}. Usually means the node is short "
                "of CPU for the load's bursts, or that an HA partner is slow to "
                f"answer. It answered {disc} DISCOVER(s) over "
                "the same window, so the server looks healthy by its other checks, "
                "while each affected client pays a full retransmit round."
            )
        if recv:
            # Reported, never alerted on: this number legitimately includes
            # MAC-blocklist and HA out-of-scope drops.
            message += (
                f" Separately, {recv} packet(s) were read and then discarded by "
                "Kea — that figure also counts deliberate drops (a blocklisted "
                "MAC, or an HA standby declining an out-of-scope query) and is "
                "not necessarily a fault."
            )
        matches.append((str(sid), name, message))
    return matches


async def _matching_asn_drift_subjects(
    db: AsyncSession, rule: AlertRule  # noqa: ARG001 — symmetry with sibling evaluators
) -> list[tuple[str, str, str]]:
    """Every ``asn`` row currently in ``whois_state="drift"``."""
    res = await db.execute(select(ASN).where(ASN.whois_state == "drift"))
    matches: list[tuple[str, str, str]] = []
    for row in res.scalars().all():
        display = f"AS{row.number}" + (f" ({row.name})" if row.name else "")
        new_holder = row.holder_org or "<unknown>"
        message = f"AS{row.number} WHOIS holder changed — current holder: {new_holder}"
        matches.append((str(row.id), display, message))
    return matches


async def _matching_asn_unreachable_subjects(
    db: AsyncSession, rule: AlertRule  # noqa: ARG001
) -> list[tuple[str, str, str]]:
    """Every ``asn`` row whose ``whois_data.consecutive_failures`` has
    crossed the threshold and is currently in ``whois_state="unreachable"``.

    ``consecutive_failures`` lives inside the JSONB ``whois_data`` blob
    (the refresh task increments it on every failed RDAP fetch and
    resets it on success). Reading it via ORM gives us the live value
    without a JSONB query expression.
    """
    res = await db.execute(select(ASN).where(ASN.whois_state == "unreachable"))
    matches: list[tuple[str, str, str]] = []
    for row in res.scalars().all():
        data = row.whois_data if isinstance(row.whois_data, dict) else {}
        try:
            failures = int(data.get("consecutive_failures") or 0)
        except (TypeError, ValueError):
            failures = 0
        if failures < _ASN_WHOIS_UNREACHABLE_THRESHOLD:
            continue
        display = f"AS{row.number}" + (f" ({row.name})" if row.name else "")
        message = f"AS{row.number} WHOIS unreachable — {failures} consecutive RDAP fetch failures"
        matches.append((str(row.id), display, message))
    return matches


async def _matching_rpki_roa_expiring_subjects(
    db: AsyncSession, rule: AlertRule  # noqa: ARG001
) -> list[tuple[str, str, str]]:
    """Every ROA in ``state="expiring_soon"``.

    The refresh task derives the state ladder; the alert evaluator
    just reads it. Severity is operator-chosen on the rule itself —
    soft / warning / critical for <30d / <7d / <24h respectively;
    operators create N rules with different severities + filters
    when they want graduated alerting.
    """
    res = await db.execute(select(ASNRpkiRoa).where(ASNRpkiRoa.state == "expiring_soon"))
    matches: list[tuple[str, str, str]] = []
    now = datetime.now(UTC)
    for roa in res.scalars().all():
        # Resolve the parent AS for a human-friendly display string.
        parent = await db.get(ASN, roa.asn_id)
        parent_label = f"AS{parent.number}" if parent is not None else "AS?"
        display = f"{parent_label} {roa.prefix}-{roa.max_length}"
        when = ""
        if roa.valid_to is not None:
            delta = roa.valid_to - now
            days = max(0, delta.days)
            when = f" — expires in {days}d"
        message = (
            f"RPKI ROA {parent_label} {roa.prefix} maxLen {roa.max_length} "
            f"({roa.trust_anchor}) is expiring soon{when}"
        )
        matches.append((str(roa.id), display, message))
    return matches


async def _matching_rpki_roa_expired_subjects(
    db: AsyncSession, rule: AlertRule  # noqa: ARG001
) -> list[tuple[str, str, str]]:
    """Every ROA in ``state="expired"``."""
    res = await db.execute(select(ASNRpkiRoa).where(ASNRpkiRoa.state == "expired"))
    matches: list[tuple[str, str, str]] = []
    for roa in res.scalars().all():
        parent = await db.get(ASN, roa.asn_id)
        parent_label = f"AS{parent.number}" if parent is not None else "AS?"
        display = f"{parent_label} {roa.prefix}-{roa.max_length}"
        message = (
            f"RPKI ROA {parent_label} {roa.prefix} maxLen {roa.max_length} "
            f"({roa.trust_anchor}) has expired"
        )
        matches.append((str(roa.id), display, message))
    return matches


async def _matching_bgp_hijack_subjects(
    db: AsyncSession,
    rule: AlertRule,  # noqa: ARG001 — symmetry with sibling evaluators
    detection_kind: str,
) -> list[tuple[str, str, str, str | None]]:
    """Every active ``bgp_hijack_detection`` of ``detection_kind``.

    "Active" = ``resolved_at IS NULL`` (announcement still observed and
    within the delist window) AND ``acknowledged = False`` (operator
    hasn't muted it). The detection table is the latch; the poll task
    resolves rows on delist so the standard evaluator auto-resolves the
    ``AlertEvent`` when the subject stops matching.

    Per-detection severity (``critical`` for RPKI-invalid, ``warning``
    for RPKI-unknown) rides through as the tuple's severity override.
    """
    res = await db.execute(
        select(BGPHijackDetection).where(
            BGPHijackDetection.detection_kind == detection_kind,
            BGPHijackDetection.resolved_at.is_(None),
            BGPHijackDetection.acknowledged.is_(False),
        )
    )
    matches: list[tuple[str, str, str, str | None]] = []
    for row in res.scalars().all():
        kind_label = (
            "announcing" if detection_kind == "prefix_hijack" else "announcing more-specific"
        )
        display = f"{row.observed_prefix} ← AS{row.observed_origin_asn}"
        message = (
            f"BGP hijack: AS{row.observed_origin_asn} is {kind_label} "
            f"{row.observed_prefix} (tracked prefix {row.tracked_prefix}, "
            f"expected origin AS{row.expected_origin_asn}) — "
            f"RPKI {row.rpki_status}"
        )
        matches.append((str(row.id), display, message, row.severity))
    return matches


async def _matching_bgp_lg_session_down_subjects(
    db: AsyncSession,
    rule: AlertRule,  # noqa: ARG001 — symmetry with sibling evaluators
    now: datetime,
) -> list[tuple[str, str, str]]:
    """``bgp_lg_session_down`` — an enabled peer whose session is not
    Established, sustained past a grace window.

    Grace is anchored on ``BGPLGPeer.down_since``, a watermark THIS
    function stamps on first non-established observation and clears the
    moment the session re-establishes — mirrors
    ``_matching_firewall_apply_stalled_subjects``'s ``stalled_since``
    pattern exactly. A converged session auto-resolves via
    ``evaluate_all``'s standard "subject no longer matches" diff; no
    explicit resolve logic needed here.
    """
    rows = (
        await db.execute(
            select(BGPLGPeer, LookingGlassCollector)
            .join(LookingGlassCollector, LookingGlassCollector.id == BGPLGPeer.collector_id)
            .where(BGPLGPeer.enabled.is_(True))
        )
    ).all()

    matches: list[tuple[str, str, str]] = []
    for peer, collector in rows:
        if peer.session_state == "established":
            if peer.down_since is not None:
                peer.down_since = None
            continue
        if peer.source == PEER_SOURCE_BMP and peer.session_state == "unknown":
            # The router's BMP session is down: that says nothing about the
            # neighbour, and one router would raise an event per neighbour.
            continue
        if peer.down_since is None:
            peer.down_since = now  # first observation — start the grace clock
            continue
        if (now - peer.down_since) <= _BGP_LG_SESSION_DOWN_GRACE:
            continue
        collector_note = (
            f"collector '{collector.name}' is also reporting {collector.status}"
            if collector.status != "active"
            else f"collector '{collector.name}' is reporting normally"
        )
        display = f"{peer.name} (AS{peer.peer_asn} @ {peer.peer_address})"
        message = (
            f"BGP Looking Glass session '{peer.name}' to AS{peer.peer_asn} "
            f"({peer.peer_address}) has been {peer.session_state} since "
            f"{peer.down_since.isoformat()} — last known {peer.prefixes_received} "
            f"prefixes received; {collector_note}."
        )
        matches.append((str(peer.id), display, message))
    return matches


async def _matching_bgp_lg_rpki_invalid_route_subjects(
    db: AsyncSession,
    rule: AlertRule,  # noqa: ARG001
) -> list[tuple[str, str, str, str | None]]:
    """``bgp_lg_rpki_invalid_route`` — every active learned route whose
    RPKI status is ``invalid`` (computed at ingest via
    ``derive_rpki_status_batch``, no re-validation needed here). Always
    rides in at ``critical`` severity via a severity override — RPKI
    invalidity on YOUR OWN table is the strongest possible in-network
    leak/misconfig signal (mirrors ``severity_for_rpki``'s "invalid ⇒
    critical" mapping from the #527 hijack monitor)."""
    rows = (
        await db.execute(
            select(BGPLGRoute, BGPLGPeer)
            .join(BGPLGPeer, BGPLGPeer.id == BGPLGRoute.peer_id)
            .where(
                BGPLGRoute.rpki_status == RPKI_INVALID,
                BGPLGRoute.withdrawn_at.is_(None),
                installed_view_clause(),
            )
            .limit(_BGP_LG_MAX_EVENTS)
        )
    ).all()
    matches: list[tuple[str, str, str, str | None]] = []
    for route, peer in rows:
        display = f"{route.prefix} ← AS{route.origin_asn}"
        message = (
            f"RPKI-invalid route in the Looking Glass RIB: {route.prefix} originated by "
            f"AS{route.origin_asn}, learned from peer '{peer.name}' (AS{peer.peer_asn}) — "
            f"no covering ROA authorises this origin/length."
        )
        matches.append((str(route.id), display, message, severity_for_rpki(RPKI_INVALID)))
    if len(rows) >= _BGP_LG_MAX_EVENTS:
        logger.warning("bgp_lg_rpki_invalid_route_truncated", cap=_BGP_LG_MAX_EVENTS)
    return matches


async def _matching_bgp_lg_unexpected_origin_subjects(
    db: AsyncSession,
    rule: AlertRule,  # noqa: ARG001
) -> list[tuple[str, str, str]]:
    """``bgp_lg_unexpected_origin`` — an owned tracked prefix (exact
    CIDR match against ``BGPTrackedPrefix``) learned in the live RIB
    with an origin ASN outside ``expected_origin_set(tracked)``. Same
    "internal hijack / fat-fingered redistribute / route leak" shape as
    #527's exact-prefix detector, reading the internal RIB instead of
    RIPEstat."""
    rows = (
        await db.execute(
            select(BGPLGRoute, BGPTrackedPrefix, BGPLGPeer)
            .join(BGPTrackedPrefix, BGPTrackedPrefix.prefix == BGPLGRoute.prefix)
            .join(BGPLGPeer, BGPLGPeer.id == BGPLGRoute.peer_id)
            .where(
                BGPTrackedPrefix.enabled.is_(True),
                BGPLGRoute.withdrawn_at.is_(None),
                installed_view_clause(),
                BGPLGRoute.origin_asn.is_not(None),
            )
            .limit(_BGP_LG_MAX_EVENTS)
        )
    ).all()
    matches: list[tuple[str, str, str]] = []
    for route, tracked, peer in rows:
        if route.origin_asn in expected_origin_set(tracked):
            continue
        display = (
            f"{route.prefix} ← AS{route.origin_asn} (expected AS{tracked.expected_origin_asn})"
        )
        message = (
            f"Tracked prefix {tracked.prefix} is learned with unexpected origin "
            f"AS{route.origin_asn} (expected AS{tracked.expected_origin_asn}) via peer "
            f"'{peer.name}' — possible internal leak or misconfigured redistribution."
        )
        matches.append((str(route.id), display, message))
    return matches


async def _matching_bgp_lg_more_specific_subjects(
    db: AsyncSession,
    rule: AlertRule,  # noqa: ARG001
) -> list[tuple[str, str, str]]:
    """``bgp_lg_more_specific`` — a route STRICTLY more specific
    (Postgres ``<<``, contained-and-not-equal) than an owned tracked
    aggregate, with an unexpected origin. The classic internal
    sub-prefix leak that wins BGP best-path over your aggregate via
    longest-match. Same origin-allowlist semantics as
    ``_matching_bgp_lg_unexpected_origin_subjects`` — only the
    containment operator differs (exact ``==`` there, strict ``<<``
    here)."""
    rows = (
        await db.execute(
            select(BGPLGRoute, BGPTrackedPrefix, BGPLGPeer)
            .join(BGPTrackedPrefix, BGPLGRoute.prefix.op("<<")(BGPTrackedPrefix.prefix))
            .join(BGPLGPeer, BGPLGPeer.id == BGPLGRoute.peer_id)
            .where(
                BGPTrackedPrefix.enabled.is_(True),
                BGPLGRoute.withdrawn_at.is_(None),
                installed_view_clause(),
                BGPLGRoute.origin_asn.is_not(None),
            )
            .limit(_BGP_LG_MAX_EVENTS)
        )
    ).all()
    matches: list[tuple[str, str, str]] = []
    for route, tracked, peer in rows:
        if route.origin_asn in expected_origin_set(tracked):
            continue
        display = f"{route.prefix} (more-specific of {tracked.prefix}) ← AS{route.origin_asn}"
        message = (
            f"More-specific {route.prefix} of owned aggregate {tracked.prefix} learned with "
            f"unexpected origin AS{route.origin_asn} (expected AS{tracked.expected_origin_asn}) "
            f"via peer '{peer.name}' — this sub-prefix wins best-path over your aggregate."
        )
        matches.append((str(route.id), display, message))
    return matches


async def _matching_bgp_lg_route_flap_subjects(
    db: AsyncSession,
    rule: AlertRule,
    now: datetime,
) -> list[tuple[str, str, str]]:
    """``bgp_lg_route_flap`` — an active route whose lifetime flap count
    (``BGPLGRoute.flap_count``, bumped once per absence-withdraw in
    ``routes_ingest.py``) has crossed ``rule.threshold_percent`` (reused
    as a raw flap-count floor — same int-as-count convention as
    ``voice_lease_count_below`` / ``stale_ip_count``), AND the most
    recent flap (``last_flap_at``) is within the trailing
    ``_BGP_LG_FLAP_WINDOW``. The recency gate is what makes this a
    "currently unstable" predicate rather than a permanent scar —
    once no new flap lands for the window, the route drops out of the
    match set and the AlertEvent auto-resolves via the standard diff.
    """
    threshold = rule.threshold_percent or _BGP_LG_FLAP_COUNT_DEFAULT
    since = now - _BGP_LG_FLAP_WINDOW
    rows = (
        await db.execute(
            select(BGPLGRoute, BGPLGPeer)
            .join(BGPLGPeer, BGPLGPeer.id == BGPLGRoute.peer_id)
            .where(
                BGPLGRoute.flap_count >= threshold,
                installed_view_clause(),
                BGPLGRoute.last_flap_at.is_not(None),
                BGPLGRoute.last_flap_at >= since,
            )
            .limit(_BGP_LG_MAX_EVENTS)
        )
    ).all()
    matches: list[tuple[str, str, str]] = []
    win_min = int(_BGP_LG_FLAP_WINDOW.total_seconds() // 60)
    for route, peer in rows:
        display = f"{route.prefix} via {peer.name}"
        message = (
            f"Route {route.prefix} via peer '{peer.name}' (AS{peer.peer_asn}) has flapped "
            f"{route.flap_count} times, most recently {route.last_flap_at.isoformat()} "
            f"(threshold {_thr(threshold)} within the trailing ~{win_min} min) — unstable path."
        )
        matches.append((str(route.id), display, message))
    return matches


async def _matching_bgp_lg_missing_advertisement_subjects(
    db: AsyncSession,
    rule: AlertRule,  # noqa: ARG001
) -> list[tuple[str, str, str]]:
    """``bgp_lg_missing_advertisement`` — a subnet flagged
    ``bgp_should_advertise`` with NO active learned route covering it
    (Postgres ``>>=``, contains-or-equal) across ANY peer.

    Deliberately does NOT wait on Phase 3's ``matched_subnet_id``
    resolution — that FK is populated by a longest-prefix-match
    reconcile that may not exist yet. This does the CIDR containment
    check directly against ``BGPLGRoute.prefix`` so the alert works
    whether or not Phase 3 has landed. ``Subnet``'s global soft-delete
    query filter (``app.db._filter_soft_deleted``) already excludes
    trashed subnets — no explicit ``deleted_at`` predicate needed.
    """
    covering_exists = (
        select(BGPLGRoute.id)
        .where(
            BGPLGRoute.withdrawn_at.is_(None),
            installed_view_clause(),
            BGPLGRoute.prefix.op(">>=")(Subnet.network),
        )
        .correlate(Subnet)
        .exists()
    )
    rows = (
        (
            await db.execute(
                select(Subnet)
                .where(Subnet.bgp_should_advertise.is_(True), ~covering_exists)
                .limit(_BGP_LG_MAX_EVENTS)
            )
        )
        .scalars()
        .all()
    )
    matches: list[tuple[str, str, str]] = []
    for subnet in rows:
        display = f"{subnet.network} ({subnet.name})" if subnet.name else str(subnet.network)
        message = (
            f"Subnet {subnet.network} is flagged 'should advertise via BGP' but no active "
            f"Looking Glass peer is currently learning a covering route — check redistribution "
            f"on your edge routers."
        )
        matches.append((str(subnet.id), display, message))
    return matches


# Suppress the unused-import warning for ``timedelta`` when this module
# is read in isolation — used in expiring-soon message rendering.
_ = timedelta


async def _matching_server_subjects(
    db: AsyncSession, rule: AlertRule
) -> list[tuple[str, str, str]]:
    """Return matches for a server_unreachable rule."""
    server_type = rule.server_type or "any"
    matches: list[tuple[str, str, str]] = []

    if server_type in ("dns", "any"):
        res = await db.execute(
            select(DNSServer).where(
                or_(DNSServer.status == "unreachable", DNSServer.status == "error"),
                # A paused server keeps the status it had (#7350).
                DNSServer.maintenance_mode.is_(False),
                # A server that is being removed (#4173) has its agent refused.
                or_(
                    DNSServer.removing_at.is_(None),
                    DNSServer.removing_at < datetime.now(UTC) - REMOVAL_QUIET_FOR,
                ),
            )
        )
        for s in res.scalars().all():
            display = f"DNS {s.name}"
            message = f"DNS server {s.name} is {s.status}"
            matches.append((f"dns:{s.id}", display, message))

    if server_type in ("dhcp", "any"):
        res = await db.execute(
            select(DHCPServer).where(
                or_(
                    and_(
                        DHCPServer.removing_at.is_(None),
                        # A paused server keeps the status it had (#7350).
                        DHCPServer.maintenance_mode.is_(False),
                        or_(DHCPServer.status == "unreachable", DHCPServer.status == "error"),
                    ),
                    # Nothing checks a server that is being removed (#6977). One
                    # that still is after this long never gets to the end of it.
                    DHCPServer.removing_at < datetime.now(UTC) - DHCP_REMOVAL_QUIET_FOR,
                )
            )
        )
        for s in res.scalars().all():
            name = s.removing_name or s.name
            state = "still being removed" if s.removing_at is not None else s.status
            matches.append((f"dhcp:{s.id}", f"DHCP {name}", f"DHCP server {name} is {state}"))

    return matches


# ── Domain rule evaluators ──────────────────────────────────────────


_SEVERITY_ORDER = ("info", "warning", "critical")


_NUM_RE = re.compile(r"\d+(?:\.\d+)?%?")

# #6124 — the rules whose open event keeps the message it fired (or last
# escalated) with and appends "[latest reading: ...]" (#2839, #6364; see
# ``_latest_reading``): the DNS threat rules, whose
# message is the evidence of the finding, and the appliance disk and storage
# rules. Every other rule's open message follows the latest reading. Such a
# message can hold a time, an elapsed age, a running total or an identifier,
# and the suffix joins the digits that changed with no words
# ("[now: 58.986019]", #4720, #4934). Following is the default so a new rule
# cannot do that by omission; a rule added here must not print a time in its
# message (test_alert_message_follows_reading_6124). Text only: delivery is by
# severity and dedup / closing by subject. A rule that judges a level or a
# count and follows the reading names the worst value in words
# (``_worst_reading``, #6350, #6356), so it is not here either.
_PEAK_READING_RULES = frozenset(
    {
        RULE_TYPE_DNS_TUNNELING,
        RULE_TYPE_DNS_BEACONING,
        RULE_TYPE_DNS_DGA,
        # Also: what these print while a reading is missing ("can no longer be
        # read") names no finding, so the finding has to stay beside it.
        RULE_TYPE_APPLIANCE_STORAGE_DEGRADED,
        RULE_TYPE_APPLIANCE_DISK_SMART_FAILING,
        RULE_TYPE_APPLIANCE_DISK_WEAR_HIGH,
        RULE_TYPE_APPLIANCE_DISK_USAGE,
    }
)


def _message_numbers(message: str) -> tuple[str, list[str]]:
    """Split a message into its digit-free skeleton and its numeric tokens."""
    return _NUM_RE.sub("#", message), _NUM_RE.findall(message)


# #6364 — the DNS threat and appliance disk / storage rules add their latest
# reading in words, not as the bare numbers that changed. Per DNS rule: the part
# of the matcher's message that holds the reading, and how to say it.
_DNS_READINGS: dict[str, tuple[str, str]] = {
    RULE_TYPE_DNS_TUNNELING: (
        r"scored (\d+)/100 for tunneling behaviour across (\d+) hourly window\(s\) "
        r"\((\d+) queries\)(, concentrated on \S+?)?\. ",
        "score {0}/100 across {1} hourly window(s), {2} queries{3}",
    ),
    # The detail up to " — " is the reading; the rest is advice.
    RULE_TYPE_DNS_BEACONING: (
        r"periodic callback behaviour \((\d+)/100\)\. (.*?)(?: — |$)",
        "score {0}/100, {1}",
    ),
    RULE_TYPE_DNS_DGA: (
        r"algorithmically-generated domain names \((\d+)/100\)\. (.*?)(?: — |$)",
        "score {0}/100, {1}",
    ),
}

_APPLIANCE_READING_RULES = frozenset(
    {
        RULE_TYPE_APPLIANCE_STORAGE_DEGRADED,
        RULE_TYPE_APPLIANCE_DISK_SMART_FAILING,
        RULE_TYPE_APPLIANCE_DISK_WEAR_HIGH,
        RULE_TYPE_APPLIANCE_DISK_USAGE,
    }
)


def _latest_reading(rule_type: str, peak: str, current: str) -> str | None:
    """``current`` as words to put after ``peak``, or None for a rule that adds
    only the changed numbers."""
    if rule_type in _DNS_READINGS:
        pattern, words = _DNS_READINGS[rule_type]
        found = re.search(pattern, current)
        return words.format(*(g or "" for g in found.groups())) if found else current
    if rule_type in _APPLIANCE_READING_RULES:
        # Each finding is a sentence of its own that names what its numbers
        # are, so the sentences that changed are the reading.
        changed = [s for s in re.split(r"(?<=\.) ", current) if s not in peak]
        return " ".join(changed) or current
    return None


def _compose_peak_and_now(peak: str, current: str, rule_type: str = "") -> str:
    """The message of an open event whose reading has moved off its peak (#2839)."""
    if current == peak:
        return peak
    words = _latest_reading(rule_type, peak, current)
    if words is not None:
        return f"{peak} [latest reading: {words.rstrip('.')}]"
    cur_skel, cur_nums = _message_numbers(current)
    peak_skel, peak_nums = _message_numbers(peak)
    if cur_skel == peak_skel and len(cur_nums) == len(peak_nums):
        now = " / ".join(c for c, p in zip(cur_nums, peak_nums, strict=True) if c != p)
    else:
        now = current
    return f"{peak} [now: {now}]"


# #3233 — a matcher prints each rule knob it reports (a threshold, a floor,
# a day count) through ``_thr``. During an evaluation pass that wraps the
# value in a nonce-bearing pair of private-use markers, which ``evaluate_all`` strips before
# the message is stored, keeping only WHICH numeric tokens were thresholds.
# Outside a pass (a matcher called directly) ``_thr`` is plain formatting.
_MARK_THRESHOLDS: ContextVar[bool] = ContextVar("_alert_mark_thresholds", default=False)
# #3558 — the marks carry a per-process random nonce. Operator text (a subnet
# name, a pool name) is interpolated into the same message and may itself hold
# U+E000 / U+E001; a bare pair would be read as a mark and stripped from the
# stored message and every notification. Only a pair holding the nonce, which
# no operator can know, is a mark.
_THR_NONCE = secrets.token_hex(8)
_THR_OPEN, _THR_CLOSE = f"\ue000{_THR_NONCE}\ue001", f"\ue001{_THR_NONCE}\ue000"
_THR_MARK_RE = re.compile(f"{re.escape(_THR_OPEN)}(.*?){re.escape(_THR_CLOSE)}", re.DOTALL)


def _thr(value: object, fmt: str = "") -> str:
    """Format a rule knob that an alert message prints as a threshold (#3233)."""
    text = format(value, fmt)
    return f"{_THR_OPEN}{text}{_THR_CLOSE}" if _MARK_THRESHOLDS.get() else text


def _unmark_thresholds(marked: str) -> tuple[str, frozenset[int]]:
    """Strip ``_thr`` marks: the clean message, and which of its numeric tokens
    (indices into :func:`_message_numbers`) are thresholds."""
    parts: list[str] = []
    starts: list[int] = []
    pos = length = 0
    for m in _THR_MARK_RE.finditer(marked):
        parts.append(marked[pos : m.start()])
        length += m.start() - pos
        starts.append(length)
        parts.append(m.group(1))
        length += len(m.group(1))
        pos = m.end()
    parts.append(marked[pos:])
    clean = "".join(parts)
    if not starts:
        return clean, frozenset()
    idx = frozenset(
        i
        for i, tok in enumerate(_NUM_RE.finditer(clean))
        if any(tok.start() <= st < tok.end() for st in starts)
    )
    return clean, idx


def _restate_edited_thresholds(peak: str, current: str, threshold_idx: frozenset[int]) -> str:
    """Carry the rule's current thresholds into a peak message (#3233).

    A threshold edit leaves the rule's open events as they are, so the peak
    message still prints the old threshold; the composer would then show the
    threshold, unlabelled, as the current reading. ``threshold_idx`` names the
    numeric tokens the matcher printed as thresholds, so when the peak was
    rendered from the same template (same skeleton) exactly those tokens are
    taken from the current message. Readings are never rewritten, whatever
    their value; a peak from another template is left to the composer.
    """
    if not threshold_idx:
        return peak
    cur_skel, cur_nums = _message_numbers(current)
    peak_skel, peak_nums = _message_numbers(peak)
    if cur_skel != peak_skel or len(cur_nums) != len(peak_nums):
        return peak
    idx = iter(range(len(peak_nums)))

    def sub(m: re.Match[str]) -> str:
        i = next(idx)
        return cur_nums[i] if i in threshold_idx else m.group(0)

    return _NUM_RE.sub(sub, peak)


def _severity_rank(severity: str) -> int:
    """Ordinal rank for an alert severity: ``info < warning < critical``.

    Unknown / unexpected values rank as ``warning`` (1) — same default
    the pre-existing escalation helper used. Shared by the expiring-rule
    escalation helper and the ``evaluate_all`` open-event loop so an
    already-open ``*_expiring`` event can be bumped up (never down) as
    its expiry date nears.
    """
    return {"info": 0, "warning": 1, "critical": 2}.get(severity, 1)


def _event_severity(rule_severity: str, override: str | None) -> str:
    """The severity ``evaluate_all`` opens / escalates an event at (#4883).

    The rule's Severity is a *floor* for every rule type: a matcher that
    carries its own level (a ramp, a fixed ``warning``) can raise the event
    above it but never below, so a rule set to Critical always opens
    critical. Every open / escalate in the evaluator goes through here, so a
    new rule type cannot ignore the operator's Severity.
    """
    if override is None:
        return rule_severity
    return override if _severity_rank(override) > _severity_rank(rule_severity) else rule_severity


def _escalate_severity_for_expiring(
    base_severity: str,
    *,
    threshold_days: int,
    days_to_expiry: float,
) -> str:
    """For ``domain_expiring`` we widen the rule's base severity based
    on how close the actual expiry is — the issue spec calls for soft
    at threshold / warning at threshold/4 / critical at threshold/12.

    The base severity acts as a *floor*: a rule authored with
    ``severity="critical"`` always fires critical; a rule authored
    with ``severity="info"`` upgrades to warning / critical as the
    expiry window narrows. This way operators get one rule per
    domain (or zero — defaults to warning at threshold/4), not three.
    """

    base_rank = _severity_rank(base_severity)
    actual_rank = 0  # info at the soft threshold

    # Avoid division blowups for absurdly small thresholds. Floor of 1.
    safe = max(1, threshold_days)
    if days_to_expiry <= safe / 12:
        actual_rank = 2  # critical
    elif days_to_expiry <= safe / 4:
        actual_rank = 1  # warning

    final = max(base_rank, actual_rank)
    return _SEVERITY_ORDER[final]


def _domain_data_age(d: Domain) -> str:
    """For a domain no schedule re-reads (#6190), say how old the facts are."""
    if d.data_fetched_at is None or not manual_refresh_only(d.name, d.data_source):
        return ""
    return (
        f". Read from the registry on {d.data_fetched_at.date().isoformat()}; this "
        "domain is updated only by Refresh WHOIS"
    )


async def _matching_domain_expiring_subjects(
    db: AsyncSession,
    rule: AlertRule,
    now: datetime,
) -> list[tuple[str, str, str, str]]:
    """Return ``[(subject_id, display, message, severity)]`` for the
    ``domain_expiring`` rule type. Severity escalates per the
    threshold/4 / threshold/12 boundaries.
    """
    threshold_days = rule.threshold_days or _DEFAULT_EXPIRING_THRESHOLD_DAYS
    cutoff = now + timedelta(days=threshold_days)

    rows = (
        (
            await db.execute(
                select(Domain)
                .where(Domain.expires_at.is_not(None))
                .where(Domain.expires_at <= cutoff)
            )
        )
        .scalars()
        .all()
    )

    matches: list[tuple[str, str, str, str]] = []
    for d in rows:
        # Defensive coerce — Postgres returns timezone-aware, but
        # tests may construct naive datetimes.
        exp = d.expires_at
        if exp is None:
            continue
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=UTC)
        delta = exp - now
        days_to_expiry = delta.total_seconds() / 86400.0

        sev = _escalate_severity_for_expiring(
            rule.severity,
            threshold_days=threshold_days,
            days_to_expiry=days_to_expiry,
        )

        if days_to_expiry <= 0:
            descriptor = "expired"
        elif days_to_expiry < 1:
            descriptor = "expires within 24 h"
        else:
            descriptor = f"expires in {int(days_to_expiry)} day(s)"

        message = (
            f"Domain {d.name} {descriptor} (expires_at "
            f"{exp.isoformat()}, threshold {_thr(threshold_days)} d)"
        ) + _domain_data_age(d)
        matches.append((str(d.id), d.name, message, sev))
    return matches


async def _matching_tls_cert_expiring_subjects(
    db: AsyncSession,
    rule: AlertRule,
    now: datetime,
) -> list[tuple[str, str, str, str]]:
    """``tls_cert_expiring`` — escalating-expiry rule over the latest-known
    ``not_after`` per enabled target (same severity ramp as domain_expiring).
    Auto-resolves via the generic loop once the cert is renewed past the
    cutoff (not_after moves out → no longer returned)."""
    threshold_days = rule.threshold_days or _DEFAULT_EXPIRING_THRESHOLD_DAYS
    cutoff = now + timedelta(days=threshold_days)
    rows = (
        (
            await db.execute(
                select(TLSCertTarget).where(
                    TLSCertTarget.enabled.is_(True),
                    TLSCertTarget.not_after.is_not(None),
                    TLSCertTarget.not_after <= cutoff,
                    # NOTE: intentionally NOT excluding unreachable here — a
                    # cert's expiry is a fact from the last good probe, so a
                    # briefly-unreachable endpoint near expiry should keep the
                    # expiring event OPEN (excluding it makes the generic loop
                    # resolve→reopen → notification flap on a flapping host).
                    # The unreachable rule co-fires to signal the data is stale.
                )
            )
        )
        .scalars()
        .all()
    )
    matches: list[tuple[str, str, str, str]] = []
    for t in rows:
        exp = t.not_after
        if exp is None:
            continue
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=UTC)
        days_to_expiry = (exp - now).total_seconds() / 86400.0
        sev = _escalate_severity_for_expiring(
            rule.severity,
            threshold_days=threshold_days,
            days_to_expiry=days_to_expiry,
        )
        if days_to_expiry <= 0:
            descriptor = "expired"
        elif days_to_expiry < 1:
            descriptor = "expires within 24 h"
        else:
            descriptor = f"expires in {int(days_to_expiry)} day(s)"
        label = t.display_name or t.host
        message = (
            f"TLS cert for {label} {descriptor} (not_after "
            f"{exp.isoformat()}, threshold {_thr(threshold_days)} d)"
        )
        matches.append((str(t.id), label, message, sev))
    return matches


async def _matching_tls_cert_chain_invalid_subjects(
    db: AsyncSession, rule: AlertRule
) -> list[tuple[str, str, str]]:
    """``tls_cert_chain_invalid`` — fires for a reachable, unexpired cert
    that isn't usable: an untrusted chain (self-signed / wrong CA / broken
    chain → ``chain_valid IS FALSE``) OR a trusted chain served on the wrong
    hostname (SAN/CN mismatch → ``chain_valid IS TRUE`` but the probed name
    isn't covered). ``derive_tls_state`` buckets BOTH as ``STATE_MISMATCH``
    (expiry + unreachable take precedence in that ordering), so keying on the
    state covers the hostname-mismatch case the rule advertises without
    double-paging an expired or down cert (owned by the expiring /
    unreachable rules). Auto-resolves once a probe validates + name-matches."""
    rows = (
        (
            await db.execute(
                select(TLSCertTarget).where(
                    TLSCertTarget.enabled.is_(True),
                    TLSCertTarget.state == STATE_MISMATCH,
                )
            )
        )
        .scalars()
        .all()
    )
    matches: list[tuple[str, str, str]] = []
    for t in rows:
        label = t.display_name or t.host
        if t.chain_valid is False:
            detail = t.chain_error or "certificate chain did not validate"
        else:
            # Trusted chain, wrong name — the SAN-drift case the module advertises.
            detail = "certificate served does not match the expected hostname (SAN mismatch)"
        message = f"TLS cert for {label} invalid: {detail}"
        matches.append((str(t.id), label, message))
    return matches


async def _matching_tls_cert_unreachable_subjects(
    db: AsyncSession, rule: AlertRule
) -> list[tuple[str, str, str]]:
    """``tls_cert_unreachable`` — fires while the endpoint can't be probed,
    gated on a couple of consecutive failures so a single transient blip
    doesn't page. Auto-resolves on the next successful probe."""
    rows = (
        (
            await db.execute(
                select(TLSCertTarget).where(
                    TLSCertTarget.enabled.is_(True),
                    TLSCertTarget.state == STATE_UNREACHABLE,
                    TLSCertTarget.consecutive_failures >= _TLS_CERT_UNREACHABLE_MIN_FAILURES,
                )
            )
        )
        .scalars()
        .all()
    )
    matches: list[tuple[str, str, str]] = []
    for t in rows:
        label = t.display_name or t.host
        message = (
            f"TLS endpoint {label} unreachable "
            f"({t.consecutive_failures} consecutive failures): "
            f"{t.last_error or 'probe failed'}"
        )
        matches.append((str(t.id), label, message))
    return matches


async def _evaluate_tls_cert_transition_rule(
    db: AsyncSession,
    rule: AlertRule,
    now: datetime,
    *,
    value_attr: str = "fingerprint_sha256",
    what: str = "fingerprint",
) -> tuple[int, int, int, int, int]:
    """Transition-once rule over a per-target cert attribute, modelled on
    :func:`_evaluate_domain_transition_rule`. ``value_attr`` selects the
    watched column:

    * ``fingerprint_sha256`` (``tls_cert_changed``) — any cert swap;
      legitimate on renewal, suspicious otherwise.
    * ``issuer_cn`` (``tls_cert_issuer_changed``) — the issuing CA changed,
      i.e. cert-rotation *deviation* (a normally-ACME cert coming back from a
      different issuer). Higher-signal than a plain fingerprint change.

    First sighting records a silent baseline; open events auto-resolve after
    ``_TRANSITION_AUTO_RESOLVE_DAYS``."""
    targets = await audit_forward._load_targets()  # noqa: SLF001

    opened = resolved = delivered_syslog = delivered_webhook = delivered_smtp = 0

    open_res = await db.execute(
        select(AlertEvent).where(
            AlertEvent.rule_id == rule.id,
            AlertEvent.resolved_at.is_(None),
        )
    )
    open_events = list(open_res.scalars().all())
    open_by_subject: dict[str, AlertEvent] = {ev.subject_id: ev for ev in open_events}

    cutoff = now - timedelta(days=_TRANSITION_AUTO_RESOLVE_DAYS)
    for ev in list(open_events):
        if ev.fired_at < cutoff:
            ev.resolved_at = now
            resolved += 1
            del open_by_subject[ev.subject_id]

    last_event_res = await db.execute(
        select(AlertEvent).where(AlertEvent.rule_id == rule.id).order_by(AlertEvent.fired_at.desc())
    )
    last_event_by_subject: dict[str, AlertEvent] = {}
    for ev in last_event_res.scalars().all():
        last_event_by_subject.setdefault(ev.subject_id, ev)

    rows = (
        (await db.execute(select(TLSCertTarget).where(TLSCertTarget.enabled.is_(True))))
        .scalars()
        .all()
    )
    for t in rows:
        subject_id = str(t.id)
        current_value = getattr(t, value_attr)
        if open_by_subject.get(subject_id) is not None:
            continue

        prior_event = last_event_by_subject.get(subject_id)
        if prior_event is not None and isinstance(prior_event.last_observed_value, dict):
            prior_value = prior_event.last_observed_value.get("to")
        else:
            prior_value = None

        label = t.display_name or t.host
        # No prior value: never seen, or the target was pointed elsewhere
        # since (``forget_endpoint``, #7023).
        if prior_value is None:
            if current_value is None:
                continue
            db.add(
                AlertEvent(
                    rule_id=rule.id,
                    subject_type="tls_cert",
                    subject_id=subject_id,
                    subject_display=label,
                    severity="info",
                    message=f"Initial TLS cert {what} baseline for {label}: {current_value}",
                    fired_at=now,
                    resolved_at=now,
                    last_observed_value={"from": None, "to": current_value},
                )
            )
            continue

        if current_value is None or current_value == prior_value:
            continue

        message = f"TLS cert {what} for {label} changed: {prior_value} → {current_value}"
        event = AlertEvent(
            rule_id=rule.id,
            subject_type="tls_cert",
            subject_id=subject_id,
            subject_display=label,
            severity=rule.severity,
            message=message,
            fired_at=now,
            last_observed_value={"from": prior_value, "to": current_value},
        )
        db.add(event)
        await db.flush()
        ds, dw, dm = await _deliver_or_defer(rule, event, targets)
        event.delivered_syslog = ds
        event.delivered_webhook = dw
        event.delivered_smtp = dm
        opened += 1
        if ds:
            delivered_syslog += 1
        if dw:
            delivered_webhook += 1
        if dm:
            delivered_smtp += 1

    return opened, resolved, delivered_syslog, delivered_webhook, delivered_smtp


async def _matching_domain_drift_subjects(
    db: AsyncSession, rule: AlertRule
) -> list[tuple[str, str, str]]:
    """``domain_nameserver_drift`` — fires for every domain whose
    operator-set ``expected_nameservers`` doesn't match the
    last-observed ``actual_nameservers``."""
    rows = (
        (await db.execute(select(Domain).where(Domain.nameserver_drift.is_(True)))).scalars().all()
    )
    matches: list[tuple[str, str, str]] = []
    for d in rows:
        expected = sorted(d.expected_nameservers or [])
        actual = sorted(d.actual_nameservers or [])
        message = f"Domain {d.name} NS drift — " f"expected={expected!r}, actual={actual!r}"
        message += _domain_data_age(d)
        matches.append((str(d.id), d.name, message))
    return matches


async def _evaluate_domain_transition_rule(
    db: AsyncSession,
    rule: AlertRule,
    *,
    field_name: str,
    rule_label: str,
    now: datetime,
) -> tuple[int, int, int, int, int]:
    """Shared body for the two "fires once on transition" domain rules.

    Walks every Domain row, looks up the most recent open event for
    ``(rule, subject_id)``. When the current value of ``field_name``
    differs from the snapshot stored in that event's
    ``last_observed_value.to``, opens a new event with the snapshot
    ``{"from": <previous>, "to": <current>}``. Auto-resolves any open
    event older than ``_TRANSITION_AUTO_RESOLVE_DAYS`` days.

    Returns ``(opened, resolved, delivered_syslog, delivered_webhook,
    delivered_smtp)`` aligned with the main evaluator's accumulators.

    Note: this approach relies on each new transition's "from" being
    the previous "to", so re-firing on the same value-pair is
    suppressed by the existing-open-event check. A registrar that
    flips A→B→A within the auto-resolve window opens two events (the
    A→B transition, then B→A); that's the intended behaviour.
    """
    targets = await audit_forward._load_targets()  # noqa: SLF001

    opened = 0
    resolved = 0
    delivered_syslog = 0
    delivered_webhook = 0
    delivered_smtp = 0

    # Index existing OPEN events by subject_id so we can compare the
    # snapshot the last firing latched against the row's current value.
    open_res = await db.execute(
        select(AlertEvent).where(
            AlertEvent.rule_id == rule.id,
            AlertEvent.resolved_at.is_(None),
        )
    )
    open_events = list(open_res.scalars().all())
    open_by_subject: dict[str, AlertEvent] = {ev.subject_id: ev for ev in open_events}

    # Auto-resolve any open transition event whose age exceeds the
    # window. Time-bounding these is important — the alternative is a
    # UI cluttered with months-old "registrar changed" rows.
    cutoff = now - timedelta(days=_TRANSITION_AUTO_RESOLVE_DAYS)
    for ev in list(open_events):
        if ev.fired_at < cutoff:
            ev.resolved_at = now
            resolved += 1
            del open_by_subject[ev.subject_id]

    # We also need each domain's *previous* observed value (i.e. the
    # last "to" we latched into an event, regardless of whether that
    # event is still open). Without it the first transition after
    # rule-create has no "from" to record. Look up the most recent
    # event row per subject — open or resolved.
    last_event_res = await db.execute(
        select(AlertEvent).where(AlertEvent.rule_id == rule.id).order_by(AlertEvent.fired_at.desc())
    )
    last_event_by_subject: dict[str, AlertEvent] = {}
    for ev in last_event_res.scalars().all():
        if ev.subject_id not in last_event_by_subject:
            last_event_by_subject[ev.subject_id] = ev

    rows = (await db.execute(select(Domain))).scalars().all()
    for d in rows:
        subject_id = str(d.id)
        current_value = getattr(d, field_name)
        # #6255 — NULL dnssec_signed is "no registry has answered": neither a
        # baseline nor, against an earlier value, a change.
        if field_name == "dnssec_signed" and current_value is None:
            continue
        # Bool / nullable string both serialise into JSON cleanly.
        if open_by_subject.get(subject_id) is not None:
            # Already an open transition for this domain — wait it
            # out (will auto-resolve at the cutoff above).
            continue

        prior_event = last_event_by_subject.get(subject_id)
        if prior_event is not None and isinstance(prior_event.last_observed_value, dict):
            prior_value = prior_event.last_observed_value.get("to")
        else:
            prior_value = None

        # First-ever sighting (no prior event): record the "first
        # observation" silently — open + immediately resolve so we
        # have a baseline without paging the operator. Unset values
        # (registrar=NULL on a row that's never been refreshed) get
        # treated as "no observation yet" and skipped.
        if prior_event is None:
            if current_value is None:
                continue
            baseline = AlertEvent(
                rule_id=rule.id,
                subject_type="domain",
                subject_id=subject_id,
                subject_display=d.name,
                severity="info",
                message=f"Initial {rule_label} baseline for {d.name}: {current_value!r}",
                fired_at=now,
                resolved_at=now,
                last_observed_value={"from": None, "to": current_value},
            )
            db.add(baseline)
            continue

        if current_value == prior_value:
            continue

        # Real transition. Open a fresh event + deliver.
        message = f"Domain {d.name} {rule_label} changed: " f"{prior_value!r} → {current_value!r}"
        event = AlertEvent(
            rule_id=rule.id,
            subject_type="domain",
            subject_id=subject_id,
            subject_display=d.name,
            severity=rule.severity,
            message=message,
            fired_at=now,
            last_observed_value={"from": prior_value, "to": current_value},
        )
        db.add(event)
        await db.flush()  # populate event.id for delivery payload
        ds, dw, dm = await _deliver_or_defer(rule, event, targets)
        event.delivered_syslog = ds
        event.delivered_webhook = dw
        event.delivered_smtp = dm
        opened += 1
        if ds:
            delivered_syslog += 1
        if dw:
            delivered_webhook += 1
        if dm:
            delivered_smtp += 1

    return opened, resolved, delivered_syslog, delivered_webhook, delivered_smtp


# ── Circuit rule evaluators ─────────────────────────────────────────


async def _matching_circuit_term_expiring_subjects(
    db: AsyncSession,
    rule: AlertRule,
    now: datetime,
) -> list[tuple[str, str, str, str]]:
    """Return ``[(subject_id, display, message, severity)]`` for the
    ``circuit_term_expiring`` rule type. Mirrors ``domain_expiring`` —
    severity escalates per ``threshold/4`` / ``threshold/12`` so a
    single rule covers info / warning / critical without three
    separate rules.

    ``status='decom'`` rows are excluded — a decommissioned circuit
    expiring is not actionable. Soft-deleted rows are also excluded.
    """
    threshold_days = rule.threshold_days or _DEFAULT_EXPIRING_THRESHOLD_DAYS
    cutoff = (now + timedelta(days=threshold_days)).date()

    rows = (
        (
            await db.execute(
                select(Circuit)
                .where(Circuit.deleted_at.is_(None))
                .where(Circuit.status != "decom")
                .where(Circuit.term_end_date.is_not(None))
                .where(Circuit.term_end_date <= cutoff)
            )
        )
        .scalars()
        .all()
    )

    matches: list[tuple[str, str, str, str]] = []
    today = now.date()
    for c in rows:
        if c.term_end_date is None:
            continue
        days_to_expiry = (c.term_end_date - today).days
        sev = _escalate_severity_for_expiring(
            rule.severity,
            threshold_days=threshold_days,
            days_to_expiry=days_to_expiry,
        )
        # The end date is inclusive: the term is still running on it.
        if days_to_expiry < 0:
            descriptor = "term has expired"
        elif days_to_expiry == 0:
            descriptor = "term expires today"
        elif days_to_expiry == 1:
            descriptor = "term expires tomorrow"
        else:
            descriptor = f"term expires in {days_to_expiry} day(s)"
        message = (
            f"Circuit {c.name} {descriptor} "
            f"(term_end_date {c.term_end_date.isoformat()}, threshold "
            f"{_thr(threshold_days)} d)"
        )
        matches.append((str(c.id), c.name, message, sev))
    return matches


# ── Appliance k3s cert evaluator (#183 Phase 6) ────────────────────


def _k3s_rotation_detail(a: Any) -> str:
    """What the node's last renewal attempt reported, for the alert message."""
    if a.k3s_cert_rotate_last_error:
        return f" Last renewal attempt failed: {a.k3s_cert_rotate_last_error}."
    if a.k3s_cert_rotate_requested_at is not None:
        return " A renewal is in progress."
    return (
        " No renewal has been attempted yet: check the supervisor is heartbeating, and"
        " that no reboot, OS upgrade or cluster change is holding the node (or, on a"
        " control plane, another member that is down)."
    )


async def _matching_k3s_api_cert_expiring_subjects(
    db: AsyncSession,
    rule: AlertRule,
    now: datetime,
) -> list[tuple[str, str, str, str]]:
    """Return ``[(subject_id, display, message, severity)]`` for the
    ``k3s_api_cert_expiring`` rule type. Mirrors the
    ``circuit_term_expiring`` shape — severity escalates per
    ``threshold/4`` (warning) / ``threshold/12`` (critical) so one
    rule covers the 30 / 7-day expiry chain.

    Only matches appliances where the supervisor has reported
    ``k3s_api_cert_expires_at`` (k3s is the runtime). Soft-deleted
    rows are excluded — a revoked appliance's cert expiring is
    operator-actionable but not via this alert.
    """
    from app.models.appliance import Appliance  # noqa: PLC0415
    from app.services.appliance.k3s_cert_rotation import (  # noqa: PLC0415
        K3S_CERT_ROTATE_WINDOW_DAYS,
    )

    threshold_days = rule.threshold_days or _DEFAULT_EXPIRING_THRESHOLD_DAYS
    cutoff = now + timedelta(days=threshold_days)

    rows = (
        (
            await db.execute(
                select(Appliance)
                .where(Appliance.revoked_at.is_(None))
                .where(Appliance.k3s_api_cert_expires_at.is_not(None))
                .where(Appliance.k3s_api_cert_expires_at <= cutoff)
            )
        )
        .scalars()
        .all()
    )

    matches: list[tuple[str, str, str, str]] = []
    for a in rows:
        if a.k3s_api_cert_expires_at is None:
            continue
        delta = a.k3s_api_cert_expires_at - now
        days_to_expiry = delta.days
        sev = _escalate_severity_for_expiring(
            rule.severity,
            threshold_days=threshold_days,
            days_to_expiry=days_to_expiry,
        )
        if days_to_expiry <= 0:
            descriptor = "has expired"
        elif days_to_expiry == 1:
            descriptor = "expires tomorrow"
        else:
            descriptor = f"expires in {days_to_expiry} day(s)"
        message = (
            f"k3s API server cert on {a.hostname} {descriptor} "
            f"({a.k3s_api_cert_expires_at.isoformat()}, threshold "
            f"{_thr(threshold_days)} d). The supervisor renews it automatically "
            f"once it is within {K3S_CERT_ROTATE_WINDOW_DAYS} days, one node at a time, "
            f"so this alert means that did not happen.{_k3s_rotation_detail(a)}"
        )
        matches.append((str(a.id), a.hostname, message, sev))
    return matches


async def _matching_secret_expiring_subjects(
    db: AsyncSession,
    rule: AlertRule,
    now: datetime,
) -> list[tuple[str, str, str, str]]:
    """Return ``[(subject_id, display, message, severity)]`` for the
    ``secret_expiring`` rule type (#76). Scans every internal credential
    that carries an expiry and fires once per credential expiring within
    ``threshold_days``:

    * **Supervisor mTLS certs** (``appliance.cert_expires_at``) — the
      internal-CA-signed cert each appliance's supervisor presents on the
      agent-comms channel. (The k3s API-server cert has its own
      ``k3s_api_cert_expiring`` rule and is intentionally NOT duplicated.)
    * **API tokens** (``api_token.expires_at``) — active tokens with an
      expiry.
    * **Rotated webhook signing secrets** (#4738) whose new value is still
      uncollected as the overlap with the old one runs out.
    * **Tailscale API access tokens** (``tailscale_tenant.api_key_expires_at``,
      #2138) — plus any tenant whose last sync got HTTP 401, which fires
      critical regardless of the recorded date.

    ``subject_id`` is ``appliance_cert:<id>`` / ``api_token:<id>`` so each
    credential latches its own event; severity escalates per ``threshold/4``
    (warning) / ``threshold/12`` (critical). TSIG keys and ACME *accounts*
    carry no expiry of their own (their issued certs do — out of scope), so
    they contribute no subjects here.
    """
    from app.config import settings  # noqa: PLC0415
    from app.models.appliance import Appliance  # noqa: PLC0415
    from app.models.auth import APIToken  # noqa: PLC0415
    from app.services.appliance.tls import certificate_store_location  # noqa: PLC0415

    threshold_days = rule.threshold_days or _DEFAULT_EXPIRING_THRESHOLD_DAYS
    cutoff = now + timedelta(days=threshold_days)
    matches: list[tuple[str, str, str, str]] = []

    def _descriptor(days: int) -> str:
        if days <= 0:
            return "has expired"
        if days == 1:
            return "expires tomorrow"
        return f"expires in {days} day(s)"

    # 1. Supervisor mTLS certs (internal CA-signed; agent-comms channel).
    certs = (
        (
            await db.execute(
                select(Appliance)
                .where(Appliance.revoked_at.is_(None))
                .where(Appliance.cert_expires_at.is_not(None))
                .where(Appliance.cert_expires_at <= cutoff)
            )
        )
        .scalars()
        .all()
    )
    for a in certs:
        if a.cert_expires_at is None:
            continue
        days = (a.cert_expires_at - now).days
        sev = _escalate_severity_for_expiring(
            rule.severity, threshold_days=threshold_days, days_to_expiry=days
        )
        message = (
            f"Supervisor mTLS certificate for appliance {a.hostname} "
            f"{_descriptor(days)} ({a.cert_expires_at.isoformat()}, threshold "
            f"{_thr(threshold_days)} d). Certificates renew on the appliance's "
            f"heartbeat, so a certificate this close to expiry means the "
            f"appliance is not heartbeating; check it, or re-key it from "
            f"the Fleet drilldown."
        )
        matches.append((f"appliance_cert:{a.id}", f"{a.hostname} supervisor cert", message, sev))

    # 2. API tokens with an expiry (active only).
    tokens = (
        (
            await db.execute(
                select(APIToken)
                .where(APIToken.is_active.is_(True))
                .where(APIToken.expires_at.is_not(None))
                .where(APIToken.expires_at <= cutoff)
                # A token the rotation sweep already replaced (#4738) expires on
                # purpose at the end of its overlap: not an alert, unless its
                # successor is still waiting to be collected.
                .where(
                    or_(
                        APIToken.successor_token_id.is_(None),
                        APIToken.successor_secret_encrypted.is_not(None),
                    )
                )
            )
        )
        .scalars()
        .all()
    )
    for t in tokens:
        if t.expires_at is None:
            continue
        days = (t.expires_at - now).days
        sev = _escalate_severity_for_expiring(
            rule.severity, threshold_days=threshold_days, days_to_expiry=days
        )
        message = (
            f"API token '{t.name}' ({t.prefix}…) {_descriptor(days)} "
            f"({t.expires_at.isoformat()}, threshold {_thr(threshold_days)} d). "
            f"Rotate it from Administration → API Tokens."
        )
        matches.append((f"api_token:{t.id}", f"{t.name} API token", message, sev))

    # 2b. Webhook signing secrets rotated on schedule (#4738) whose new value
    #     nobody has collected: when the overlap ends the old secret stops
    #     signing and a receiver still on it starts rejecting deliveries.
    from app.models.event_subscription import EventSubscription  # noqa: PLC0415

    pending_subs = (
        (
            await db.execute(
                select(EventSubscription)
                .where(EventSubscription.secret_reveal_pending.is_(True))
                .where(EventSubscription.previous_secret_expires_at.is_not(None))
                .where(EventSubscription.previous_secret_expires_at <= cutoff)
            )
        )
        .scalars()
        .all()
    )
    for sub in pending_subs:
        if sub.previous_secret_expires_at is None:
            continue
        days = (sub.previous_secret_expires_at - now).days
        sev = _escalate_severity_for_expiring(
            rule.severity, threshold_days=threshold_days, days_to_expiry=days
        )
        message = (
            f"Webhook '{sub.name}' had its signing secret rotated and the new "
            f"secret has not been collected. The previous secret stops signing "
            f"{sub.previous_secret_expires_at.isoformat()}; collect the new one from "
            f"Administration → Webhooks."
        )
        matches.append((f"webhook_secret:{sub.id}", f"{sub.name} webhook secret", message, sev))

    # 3. ACME-issued Web UI TLS certs (#438) — active letsencrypt certs
    #    nearing expiry. Distinct subject prefix from the supervisor cert
    #    so they latch independently. Phase-2 auto-renewal normally renews
    #    these well before this fires; an alert means renewal is stuck.
    from app.models.appliance import (  # noqa: PLC0415
        CERT_SOURCE_LETSENCRYPT,
        ApplianceCertificate,
    )

    web_certs = (
        (
            await db.execute(
                select(ApplianceCertificate)
                .where(ApplianceCertificate.source == CERT_SOURCE_LETSENCRYPT)
                .where(ApplianceCertificate.is_active.is_(True))
                .where(ApplianceCertificate.valid_to.is_not(None))
            )
        )
        .scalars()
        .all()
    )
    # #1895 — the alert must describe the certificate nginx actually serves.
    # A renewal commits to the DB in the worker and reaches the Secret via
    # the api, so for a while (or for good, if that hand-off is broken) the
    # stored cert is newer than the served one.
    served_valid_to = None
    served_fp = None
    if web_certs:
        served_valid_to, served_fp = await _served_web_cert_expiry()
    for c in web_certs:
        if c.valid_to is None:
            continue
        valid_to = c.valid_to
        stale_note = ""
        if served_valid_to is not None and served_fp != c.fingerprint_sha256:
            # DB-active is not what is served: judge by the served one.
            valid_to = min(c.valid_to, served_valid_to)
            stale_note = (
                f" The certificate actually served expires {served_valid_to.isoformat()}; "
                f"the active certificate stored for renewal ({c.valid_to.isoformat()}) "
                f"is not deployed to the Web UI."
            )
        if valid_to > cutoff:
            continue
        days = (valid_to - now).days
        sev = _escalate_severity_for_expiring(
            rule.severity, threshold_days=threshold_days, days_to_expiry=days
        )
        message = (
            f"Let's Encrypt Web UI certificate '{c.subject_cn or c.name}' "
            f"{_descriptor(days)} ({valid_to.isoformat()}, threshold "
            f"{_thr(threshold_days)} d). Auto-renewal may be stuck — check "
            f"{certificate_store_location(settings.appliance_mode)}.{stale_note}"
        )
        matches.append(
            (f"appliance_cert_tls:{c.id}", f"{c.subject_cn or c.name} (LE)", message, sev)
        )

    # 4. Tailscale API access tokens (#2138) — capped at 90 days by
    #    Tailscale. Fires on a recorded expiry inside the threshold, AND on a
    #    sync Tailscale refused with HTTP 401: that token is dead already,
    #    whatever date we hold (revoked early, or an operator-entered date
    #    that was wrong), and the mirror has stopped. One subject per tenant
    #    so "expiring" escalates into "rejected" on the same event.
    matches.extend(await _tailscale_token_subjects(db, rule, now, threshold_days, _descriptor))

    return matches


async def _tailscale_token_subjects(
    db: AsyncSession,
    rule: AlertRule,
    now: datetime,
    threshold_days: int,
    descriptor: Callable[[int], str],
) -> list[tuple[str, str, str, str]]:
    """``secret_expiring`` subjects for Tailscale tenant API tokens (#2138).

    Only enabled tenants holding a token, and only while the Tailscale
    integration is on: a disabled tenant syncs nothing, so a lapsed token
    breaks nothing. The token itself is never read here.
    """
    from app.models.tailscale import TailscaleTenant  # noqa: PLC0415
    from app.services.tailscale.client import is_auth_rejected  # noqa: PLC0415

    # The module is the integration's switch (#2196), not the derived
    # ``PlatformSettings`` column — which a module turned on before the
    # settings row existed never received.
    if not await feature_modules.is_module_enabled(db, "integrations.tailscale"):
        return []

    cutoff = now + timedelta(days=threshold_days)
    tenants = (
        (
            await db.execute(
                select(TailscaleTenant)
                .where(TailscaleTenant.enabled.is_(True))
                .where(TailscaleTenant.api_key_encrypted != b"")
            )
        )
        .scalars()
        .all()
    )
    out: list[tuple[str, str, str, str]] = []
    for t in tenants:
        subject = f"tailscale_tenant:{t.id}"
        display = f"{t.name} Tailscale API token"
        if is_auth_rejected(t.last_sync_error):
            out.append(
                (
                    subject,
                    display,
                    f"Tailscale rejected the API access token for tenant '{t.name}' "
                    f"(HTTP 401): it has expired or been revoked, and the tailnet "
                    f"mirror has stopped updating. Generate a new token at "
                    f"https://login.tailscale.com/admin/settings/keys and replace it "
                    f"from Integrations → Tailscale.",
                    "critical",
                )
            )
            continue
        expires_at = t.api_key_expires_at
        if expires_at is None or expires_at > cutoff:
            continue
        days = (expires_at - now).days
        sev = _escalate_severity_for_expiring(
            rule.severity, threshold_days=threshold_days, days_to_expiry=days
        )
        source = (
            "read from Tailscale"
            if t.api_key_expiry_source == "api"
            else "as entered on the tenant"
        )
        out.append(
            (
                subject,
                display,
                f"Tailscale API access token for tenant '{t.name}' "
                f"{descriptor(days)} ({expires_at.isoformat()}, {source}; threshold "
                f"{_thr(threshold_days)} d). Tailscale caps these tokens at 90 days; "
                f"generate a new one at https://login.tailscale.com/admin/settings/keys "
                f"and replace it from Integrations → Tailscale.",
                sev,
            )
        )
    return out


async def _served_web_cert_expiry() -> tuple[Any, str | None]:
    """``(not_after, sha256 fingerprint)`` of the cert in the TLS Secret.

    Read from the snapshot the api publishes on every deploy tick, not
    from kubeapi: this rule is evaluated in the Celery worker, whose
    ServiceAccount cannot read the Secret (#983 / #1445), and reading it
    directly would make the api's "Evaluate now" and the worker's sweep
    judge different certificates and flap the event. ``(None, None)``
    when there is no fresh snapshot, so the caller falls back to the
    stored row.
    """
    from app.services.appliance.bootstrap import (  # noqa: PLC0415
        read_served_cert_snapshot,
    )

    return await read_served_cert_snapshot()


async def _cluster_health_snapshot() -> dict[str, Any] | None:
    """The live cluster-health snapshot, or ``None`` off the appliance.

    Shared by the two rules that read it (``node_pressure`` and
    ``cluster_dns_degraded``) so they cannot disagree about what "unknown"
    means — the preamble was previously copied verbatim between them,
    including the message strings, so narrowing one bare ``except`` would
    have silently left the other wrong.

    **Deliberately NOT cached.** The review suggested memoizing this so
    the two rules share one gather per sweep, and a short-TTL module cache
    was tried — it broke ten ``node_pressure`` tests and, more to the
    point, it is wrong: a cache keyed on a clock answers the second rule
    with the first rule's snapshot, so a cluster that goes from healthy to
    unreadable inside the TTL keeps reporting healthy. Masking a health
    transition to save one kubeapi round trip per minute is a bad trade
    for an alerting path. The 60 s sweep can afford two gathers; the
    dashboard already does one every 2 s.

    Raises :class:`AlertDataUnavailable` when the cluster cannot be read —
    a kubeapi blip and a dead cluster look alike from here, and neither is
    evidence that a condition cleared, so returning ``[]`` would resolve
    every open event and re-open it a minute later.
    """
    import asyncio  # noqa: PLC0415

    from app.config import settings  # noqa: PLC0415

    if not settings.appliance_mode:
        return None

    from app.services.appliance import cluster_health  # noqa: PLC0415

    try:
        snap = await asyncio.to_thread(cluster_health.get_cluster_health)
    except Exception as exc:  # noqa: BLE001 - any read failure means "unknown"
        raise AlertDataUnavailable(f"cluster health unreadable: {exc}") from exc
    if not snap.get("available"):
        raise AlertDataUnavailable(f"cluster health unavailable: {snap.get('detail')}")
    return snap


async def _matching_cluster_dns_subjects(
    db: AsyncSession,  # noqa: ARG001
    rule: AlertRule,  # noqa: ARG001
) -> list[tuple[str, str, str, str | None]]:
    """``cluster_dns_degraded`` — CoreDNS down, thin, co-located, or not
    answering (#985).

    Reads the same ``get_cluster_health()`` snapshot the Cluster screen
    renders, so there is no new collector and no new permission. Running in
    the worker pod is a bonus rather than an accident: it gives the resolve
    probe a **second vantage**, since the dashboard's probe runs from
    whichever api replica served the request.

    ``None`` is never a match, in either direction. An unreadable snapshot,
    an unlistable ``kube-system``, or a cluster that labels its DNS
    differently all leave the counts unknown — and firing on unknown would
    alarm every BYO-chart install, while silently resolving on unknown would
    clear a real open event. So an unavailable block raises
    :class:`AlertDataUnavailable`, which leaves whatever was open standing.
    """
    snap = await _cluster_health_snapshot()
    if snap is None:
        return []

    cdns = snap.get("cluster_dns") or {}
    probe = cdns.get("resolve_probe") or {}
    probe_ran = bool(probe)
    probe_ok = probe.get("ok") is True

    if not cdns.get("available"):
        # The replica view is unknown. The probe may still have run — and if
        # it FAILED, that is a fact worth alerting on by itself, independent
        # of whether we could enumerate pods.
        if probe_ran and not probe_ok:
            return [
                (
                    "cluster",
                    "cluster DNS",
                    (
                        "Cluster DNS is not answering: "
                        f"{probe.get('error') or 'the resolve probe failed'}"
                        f"{_from_node_suffix(probe)}. Pods cannot resolve "
                        "*.svc.cluster.local, which breaks the api's route to Postgres "
                        "and Redis. Replica state could not be read "
                        f"({cdns.get('detail') or 'no detail'})."
                    ),
                    "critical",
                )
            ]
        raise AlertDataUnavailable(
            f"cluster DNS state unknown: {cdns.get('detail') or 'no detail'}"
        )

    ready = cdns.get("replicas_ready")
    expected = cdns.get("expected_replicas")
    spread_ok = cdns.get("spread_ok")
    nodes = cdns.get("nodes") or []

    reasons: list[str] = []
    severity: str | None = None

    if probe_ran and not probe_ok:
        reasons.append(
            f"the resolve probe failed ({probe.get('error') or 'no detail'})"
            f"{_from_node_suffix(probe)}"
        )
        severity = "critical"

    if ready == 0:
        reasons.append("no CoreDNS replica is ready")
        severity = "critical"
    elif ready is not None and expected is not None and ready < expected:
        reasons.append(f"{ready} of {expected} CoreDNS replicas ready")
        severity = severity or "warning"

    # ``len(nodes) < ready``, NOT ``len(set(nodes)) < len(nodes)``.
    #
    # The producer already emits ``sorted(set(ready_nodes))``, so the
    # deduplicated list can never contain duplicates and that test was
    # unsatisfiable — meaning #633's exact failure, the one arm of this
    # rule's WARNING severity, could never fire. The dashboard used a
    # different predicate and rendered amber, so the two surfaces
    # disagreed silently. Comparing distinct nodes against ready replicas
    # is the fact actually wanted, and it survives the dedup.
    if spread_ok is False and ready and ready > 1 and len(nodes) < ready:
        reasons.append(
            f"all {ready} ready replicas are on {len(nodes)} node"
            f"{'' if len(nodes) == 1 else 's'}"
            f" ({', '.join(nodes) if nodes else '?'}) — losing "
            f"{'it' if len(nodes) == 1 else 'one'} takes cluster DNS with it"
        )
        severity = severity or "warning"

    if not reasons:
        return []
    return [
        (
            "cluster",
            "cluster DNS",
            "Cluster DNS is degraded: "
            + "; ".join(reasons)
            + ". Every pod resolves *.svc.cluster.local through it, so this surfaces "
            "later as unrelated components failing to reach Postgres, Redis or the api.",
            severity,
        )
    ]


def _from_node_suffix(probe: dict[str, Any]) -> str:
    node = probe.get("from_node")
    return f" (probed from {node})" if node else ""


async def _matching_node_pressure_subjects(
    db: AsyncSession,
    rule: AlertRule,
) -> list[tuple[str, str, str, str | None]]:
    """``node_pressure`` — cluster nodes whose PSI shows sustained stalling.

    Reads the kubelet Summary API through the same ``get_cluster_health()``
    the Cluster screen uses, so there is no new collector and no new
    permission: whatever transport already works for the health panel works
    here (#983 Phase 2 item 6).

    NULL PSI is never a match. A kubelet older than 1.36 — or one with the
    feature off — reports nothing, and firing on that would alarm every node
    in the fleet on upgrade day while saying something false. It is the same
    rule the #882 matcher follows for an agent that has never reported.

    While an event is open the message gives the current stalls and names the
    worst ones beside them (#6356).

    Runs in a worker thread: ``get_cluster_health`` is synchronous and does
    one HTTPS round trip per node, which would otherwise stall the event
    loop for the whole 60 s tick.
    """
    # Cluster health only exists on the appliance; everywhere else the
    # ServiceAccount is not mounted and every node would silently report no
    # PSI, so skip the round trip entirely.
    snap = await _cluster_health_snapshot()
    if snap is None:
        return []

    # ``is not None``, not ``or`` — the column is numeric and the form allows
    # 0, which ``or`` would silently rewrite to 50. Every other rule in this
    # file reads its threshold the same way. Note that 0 does mean what it
    # says: ``some >= 0`` matches every node that reports PSI at all, which is
    # a legitimate (if loud) way to ask "tell me about any stalling".
    threshold = float(rule.threshold_percent if rule.threshold_percent is not None else 50)
    open_texts = await _open_event_texts(db, rule)
    matches: list[tuple[str, str, str, str | None]] = []
    for node in snap.get("nodes") or []:
        name = node.get("name")
        if not name:
            continue
        texts = open_texts.get(str(name), [])
        reasons: list[str] = []
        severity: str | None = None

        # A stall the open event has named stays named once it is back under
        # its line, so its worst is kept (#6356).
        mem_full = _psi_avg300(node.get("psi_memory"), "full")
        if mem_full is not None:
            said, worst = _stall_words(texts, "memory full-stall", mem_full)
            if mem_full >= _NODE_PRESSURE_FULL_CRITICAL_PCT:
                reasons.append(f"{said} (every runnable task blocked)")
                severity = "critical"
            elif worst >= _NODE_PRESSURE_FULL_CRITICAL_PCT:
                reasons.append(f"{said} (every runnable task blocked)")

        for label, key in (("CPU", "psi_cpu"), ("memory", "psi_memory")):
            some = _psi_avg300(node.get(key), "some")
            if some is None:
                continue
            said, worst = _stall_words(texts, f"{label} stall", some)
            if some >= threshold:
                severity = severity or "warning"
            elif worst < threshold:
                continue
            reasons.append(f"{said} (threshold {_thr(threshold, '.0f')}%)")

        # ``severity`` is set only by a stall over its line now.
        if severity:
            matches.append((str(name), str(name), "; ".join(reasons), severity))
    return matches


def _stall_words(texts: list[str], label: str, now: float) -> tuple[str, float]:
    """``("<label> X% of the last 5 min[, Y% at its worst]", worst)``."""
    now_pct = float(f"{now:.1f}")
    worst = _worst_reading(
        texts,
        rf"{label} (\d+\.\d)% of the last 5 min(?:, (\d+\.\d)% at its worst)?",
        now_pct,
    )
    at_worst = f", {worst:.1f}% at its worst" if worst > now_pct else ""
    return f"{label} {now:.1f}% of the last 5 min{at_worst}", worst


def _psi_avg300(psi: Any, kind: str) -> float | None:
    """``avg300`` for one ``some`` / ``full`` series, or None if unreported.

    None propagates all the way from the kubelet: it means the reading does
    not exist, which is a different fact from 0.0 (no pressure) and must not
    be compared against a threshold.
    """
    if not isinstance(psi, dict):
        return None
    series = psi.get(kind)
    if not isinstance(series, dict):
        return None
    val = series.get("avg300")
    # ``bool`` is an ``int`` subclass, so a JSON ``true`` would arrive as 1.0
    # and read as a real one-percent stall. Unreachable through the live path
    # today — ``cluster_health._parse_psi`` filters it first — but the two
    # functions parsing the same wire shape must not disagree about what
    # counts as a number, or a change to that filter turns into a phantom
    # alert here with nothing to point at.
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return None
    return float(val)


async def _matching_agent_config_rejected_subjects(
    db: AsyncSession,
    rule: AlertRule,  # noqa: ARG001
) -> list[tuple[str, str, str, str | None]]:
    """``agent_config_rejected`` — every agent-managed server that reported a
    failed config apply on its last heartbeat (#882).

    Reads the ``config_apply_*`` columns the three heartbeat handlers write;
    no probing, no extra round-trip. Auto-resolves through ``evaluate_all``'s
    standard "subject no longer matches" diff the moment an agent reports
    ``ok`` again.

    NULL is deliberately not a match. It means the agent has never reported —
    a pre-#882 agent, or one of the agentless drivers (Windows DNS, the cloud
    DNS providers, ``technitium_api``) that has no apply loop at all. Firing
    on those would alarm every install on upgrade day and say nothing true.
    """
    from app.models.bgp_looking_glass import LookingGlassCollector  # noqa: PLC0415
    from app.models.dhcp import DHCPServer  # noqa: PLC0415
    from app.models.dns import DNSServer  # noqa: PLC0415
    from app.services.agents.config_apply import (  # noqa: PLC0415
        FAILED_STATUSES,
        PARTIAL_APPLY_PREFIX,
        SEVERITY_BY_STATUS,
        STATUS_NO_PREVIOUS,
        STATUS_REVERT_FAILED,
        is_partial_apply,
    )

    matches: list[tuple[str, str, str, str | None]] = []
    failed = sorted(FAILED_STATUSES)
    for model, kind in (
        (DNSServer, "DNS"),
        (DHCPServer, "DHCP"),
        (LookingGlassCollector, "Looking Glass collector"),
    ):
        rows = (
            (await db.execute(select(model).where(model.config_apply_status.in_(failed))))
            .scalars()
            .all()
        )
        for row in rows:
            status = row.config_apply_status or ""
            what: str | None
            if status == STATUS_NO_PREVIOUS:
                what = (
                    "could not apply the configuration and had no previously-working "
                    "configuration to fall back to, so it may not be serving at all"
                )
            elif status == STATUS_REVERT_FAILED:
                what = (
                    "could not apply the configuration AND failed to roll back to the "
                    "previous one — its running state is unknown"
                )
            elif is_partial_apply(status, row.config_apply_error):
                what = None
            else:
                what = (
                    "rejected the configuration and rolled back to the last one that "
                    "worked, so it is healthy but NOT serving what is saved here"
                )
            detail = (row.config_apply_error or "").strip()
            if what is None:
                # Nothing was rolled back: the bundle is live and every zone
                # but the refused ones is served as saved.
                refused = detail[len(PARTIAL_APPLY_PREFIX) :]
                message = (
                    f"{kind} server '{row.name}' applied the configuration, but {refused}. "
                    "Nothing was rolled back; each reason says what to change."
                )
            else:
                message = (
                    f"{kind} server '{row.name}' {what}. "
                    f"Rejected config etag: {row.config_failed_etag or 'unknown'}."
                    + (f" Daemon reported: {detail}" if detail else "")
                )
            subject_id = f"{model.__tablename__}:{row.id}"
            matches.append(
                (subject_id, f"{row.name} ({kind})", message, SEVERITY_BY_STATUS.get(status))
            )
    return matches


def _fmt_bytes(n: int) -> str:
    size = float(max(0, n))
    if size < 1024:
        return f"{size:.0f} B"
    for unit in ("KiB", "MiB"):
        size /= 1024
        if size < 1024:
            return f"{size:.1f} {unit}"
    return f"{size / 1024:.1f} GiB"


async def _matching_agent_spool_trimmed_subjects(
    db: AsyncSession,
    rule: AlertRule,  # noqa: ARG001
    now: datetime | None = None,
) -> list[tuple[str, str, str, str | None]]:
    """``agent_spool_trimmed`` — every DNS / DHCP server whose agent reported a
    spool trim within :data:`spool_status.TRIM_RECENT_WINDOW` (#1077).

    Reads ``spool_status`` as the heartbeat stored it; no probing. NULL (never
    reported — a pre-#1077 agent or an agentless driver) is not a match, for
    the same reason it is not in ``agent_config_rejected``.
    """
    from app.models.dhcp import DHCPServer  # noqa: PLC0415
    from app.models.dns import DNSServer  # noqa: PLC0415
    from app.services.agents.spool_status import (  # noqa: PLC0415
        CRITICAL_STREAMS,
        recently_trimmed_streams,
    )

    now = now or datetime.now(UTC)
    matches: list[tuple[str, str, str, str | None]] = []
    for model, kind in ((DNSServer, "DNS"), (DHCPServer, "DHCP")):
        rows = (
            (await db.execute(select(model).where(model.spool_status.is_not(None)))).scalars().all()
        )
        for row in rows:
            trimmed = recently_trimmed_streams(row.spool_status, now=now)
            if not trimmed:
                continue
            parts = []
            for name in sorted(trimmed):
                s = trimmed[name]
                rejected = int(s.get("rejected_entries_total") or 0)
                parts.append(
                    f"{name} ({int(s.get('trimmed_entries_total') or 0)} batches, "
                    f"{_fmt_bytes(int(s.get('trimmed_bytes_total') or 0))} trimmed at the cap"
                    + (f", {rejected} refused by the control plane" if rejected else "")
                    + " since agent state was created)"
                )
            critical = bool(CRITICAL_STREAMS & set(trimmed))
            consequence = (
                " Lease events were among them: those leases have no IPAM mirror row and "
                "no DDNS record until the client renews or the agent's lease snapshot "
                "reconciles them."
                if critical
                else " The control plane will show a gap in those streams for the outage."
            )
            message = (
                f"{kind} server '{row.name}' had to discard queued data: its agent's push "
                "spool either reached its size cap during a control-plane outage and "
                "dropped the oldest batches, or gave up on a batch the control plane kept "
                "refusing (a 4xx, or a 500 that other batches did not get — see the "
                f"agent log for agent_spool_entry_poisoned). Streams affected in the last "
                f"24 h: {'; '.join(parts)}.{consequence} If it was the cap, raise "
                "AGENT_SPOOL_MAX_BYTES on the agent if outages this long are expected."
            )
            matches.append(
                (
                    f"{model.__tablename__}:{row.id}",
                    f"{row.name} ({kind})",
                    message,
                    "critical" if critical else "warning",
                )
            )
    return matches


async def _matching_agent_version_skew_subjects(
    db: AsyncSession,
    rule: AlertRule,
    now: datetime,
) -> list[tuple[str, str, str, str]]:
    """``agent_version_skew`` — every DNS / DHCP server whose agent has run
    another release than the control plane for ``threshold_days`` (#5941).

    The clock is ``version_skew_since``, which every pass stamps
    (``version_skew.stamp_version_skew``). A dev, nightly or unreported
    version is never a match, nor is an agentless driver, a server in
    maintenance mode or one being removed.
    """
    from app.models.dhcp import DHCPServer  # noqa: PLC0415
    from app.models.dns import DNSServer  # noqa: PLC0415

    days = rule.threshold_days or _AGENT_VERSION_SKEW_DAYS
    cutoff = now - timedelta(days=days)
    running = control_plane_version()
    matches: list[tuple[str, str, str, str]] = []
    for model, kind, skew_of in (
        (DNSServer, "DNS", dns_server_skew),
        (DHCPServer, "DHCP", dhcp_server_skew),
    ):
        stmt = select(model).where(
            model.version_skew_since <= cutoff,
            model.maintenance_mode.is_(False),
        )
        for row in (await db.execute(stmt)).scalars().all():
            skew = skew_of(row.driver, row.agent_version)
            if skew not in DIFFERS or getattr(row, "removing_at", None) is not None:
                continue
            since = row.version_skew_since
            message = (
                f"{kind} server '{row.name}' runs agent {row.agent_version}, {skew} of the "
                f"control plane ({running}), and has for more than {days} day(s) "
                f"(since {since.isoformat(timespec='seconds')})."
            )
            matches.append(
                (f"{model.__tablename__}:{row.id}", f"{row.name} ({kind})", message, rule.severity)
            )
    return matches


async def _matching_log_forward_dropping_subjects(
    db: AsyncSession,
    rule: AlertRule,  # noqa: ARG001
    now: datetime | None = None,
) -> list[tuple[str, str, str, str | None]]:
    """``log_forward_dropping`` — every forward target that dropped log-stream
    entries within :data:`log_stream_forward.ALERT_WINDOW_S` (#4545).

    Reads the drop counter the api process flushed onto the target row; no
    probing. A target that never dropped has a NULL timestamp and never
    matches; one whose collector recovered stops matching after the window.
    """
    from app.models.audit_forward import AuditForwardTarget  # noqa: PLC0415
    from app.services.log_stream_forward import ALERT_WINDOW_S  # noqa: PLC0415

    now = now or datetime.now(UTC)
    cutoff = now - timedelta(seconds=ALERT_WINDOW_S)
    rows = (
        (
            await db.execute(
                select(AuditForwardTarget)
                .where(AuditForwardTarget.log_stream_last_drop_at.is_not(None))
                .where(AuditForwardTarget.log_stream_last_drop_at >= cutoff)
            )
        )
        .scalars()
        .all()
    )
    return [
        (
            str(t.id),
            t.name,
            f"Forward target '{t.name}' ({t.host}:{t.port} {t.protocol.upper()}) dropped DNS "
            "query log / DHCP activity log entries, either because its queue was full or because "
            "sending to its collector failed three times: "
            f"{t.log_stream_dropped_total} dropped in total, the latest at "
            f"{t.log_stream_last_drop_at:%Y-%m-%d %H:%M} UTC. Entries stay in the Logs page "
            "for their retention window; check that the collector is reachable and fast "
            "enough, or narrow the target's stream filters or lower its query sampling.",
            "warning",
        )
        for t in rows
    ]


async def _matching_dns_memory_pressure_subjects(
    db: AsyncSession,
    rule: AlertRule,  # noqa: ARG001
) -> list[tuple[str, str, str, str | None]]:
    """``dns_memory_pressure`` — every BIND9 group whose estimated named
    memory is at 80 % or more of the smallest limit its agents report (#3551).

    The estimate is ``services/dns/memory_estimate``'s, the one the group,
    view and blocklist responses carry, so the alarm and the banner agree.
    Critical once the estimate reaches the limit itself.
    """
    from app.models.dns import DNSServer, DNSServerGroup  # noqa: PLC0415
    from app.services.dns.memory_estimate import group_memory_estimate  # noqa: PLC0415

    groups = (
        await db.execute(
            select(DNSServerGroup.id, DNSServerGroup.name)
            .where(
                DNSServerGroup.id.in_(select(DNSServer.group_id).where(DNSServer.driver == "bind9"))
            )
            .order_by(DNSServerGroup.name)
        )
    ).all()
    matches: list[tuple[str, str, str, str | None]] = []
    for gid, name in groups:
        est = await group_memory_estimate(db, gid)
        if est is None or not est.assessment.warn:
            continue
        matches.append(
            (
                str(gid),
                name,
                f"DNS server group '{name}': {est.message}",
                "critical" if est.assessment.percent >= 100 else "warning",
            )
        )
    return matches


async def _matching_dns_record_op_failed_subjects(
    db: AsyncSession,
    rule: AlertRule,  # noqa: ARG001
    now: datetime | None = None,
) -> list[tuple[str, str, str, str | None]]:
    """``dns_record_op_failed`` — every DNS server with a record op
    that gave up (``failed``) within :data:`_DNS_OP_FAILED_WINDOW` (#1232).

    Agentless servers are included since #1538: their ops now go through
    the same retry budget as agent ops, so a ``failed`` agentless op really
    does mean "after every retry" — a transient error that will recover
    sits in ``pending``, not here.
    """
    from app.models.dns import DNSRecordOp, DNSServer  # noqa: PLC0415

    now = now or datetime.now(UTC)
    # Aggregate in SQL (#5369): a flood of failed ops (hundreds of thousands)
    # must cost the same as a handful, so nothing here loads per-op rows.
    # Everything below is bounded by the number of servers (x5 zone names).
    since = now - _DNS_OP_FAILED_WINDOW
    failed = and_(DNSRecordOp.state == "failed", DNSRecordOp.updated_at >= since)
    # Zone names are stored as FQDNs; drop the root dot so the sentence
    # does not end "example.com.." (#1298 review).
    zone = func.rtrim(DNSRecordOp.zone_name, ".")
    totals = (
        await db.execute(
            select(
                DNSRecordOp.server_id,
                DNSServer.name,
                func.count(),
                func.count(zone.distinct()),
            )
            .join(DNSServer, DNSServer.id == DNSRecordOp.server_id)
            .where(failed)
            .group_by(DNSRecordOp.server_id, DNSServer.name)
        )
    ).all()
    if not totals:
        return []
    ranked = (
        select(
            DNSRecordOp.server_id.label("server_id"),
            zone.label("zone"),
            func.row_number().over(partition_by=DNSRecordOp.server_id, order_by=zone).label("rn"),
        )
        .where(failed)
        .group_by(DNSRecordOp.server_id, zone)
        .subquery()
    )
    zone_rows = (
        await db.execute(
            select(ranked.c.server_id, ranked.c.zone)
            .where(ranked.c.rn <= 5)
            .order_by(ranked.c.server_id, ranked.c.rn)
        )
    ).all()
    zones_by_server: dict[Any, list[str]] = {}
    for sid, z in zone_rows:
        zones_by_server.setdefault(sid, []).append(z)
    latest_rows = (
        (
            await db.execute(
                select(DNSRecordOp)
                .where(failed)
                .distinct(DNSRecordOp.server_id)
                .order_by(DNSRecordOp.server_id, DNSRecordOp.updated_at.desc())
            )
        )
        .scalars()
        .all()
    )
    latest_by_server = {op.server_id: op for op in latest_rows}
    matches: list[tuple[str, str, str, str | None]] = []
    for server_id, server_name, op_count, zone_count in totals:
        latest = latest_by_server[server_id]
        record = latest.record or {}
        zones = zones_by_server.get(server_id, [])
        zone_list = ", ".join(zones) + (f" and {zone_count - 5} more" if zone_count > 5 else "")
        message = (
            f"DNS server '{server_name}' could not apply {op_count} record change(s) in the "
            f"last 24 h after every retry, in zone(s) {zone_list}. The records are in "
            "SpatiumDDI but not on this server, which keeps answering with the old data. "
            "A full config render or an agent restart sends them again, but a change the "
            "server itself refused fails again until the record is corrected. Most recent: "
            f"{latest.op} {record.get('name', '?')} {record.get('type', '?')} in "
            f"{latest.zone_name.rstrip('.')}: {latest.last_error or 'no error text'}. See "
            "the server's Sync tab for every failed op."
        )
        matches.append((f"dns_server:{server_id}", f"{server_name} (DNS)", message, None))
    return matches


async def _matching_dns_agent_duplicate_instance_subjects(
    db: AsyncSession,
    rule: AlertRule,  # noqa: ARG001
    now: datetime | None = None,
) -> list[tuple[str, str, str, str | None]]:
    """``dns_agent_duplicate_instance`` — every DNS server a second live agent
    process is polling as (#2044). Reads the episode columns the config
    long-poll writes when it refuses one; no probing."""
    from app.models.dns import DNSServer  # noqa: PLC0415
    from app.services.dns.agent_instance import (  # noqa: PLC0415
        DUPLICATE_WINDOW,
        duplicate_active,
    )

    now = now or datetime.now(UTC)
    rows = (
        (
            await db.execute(
                select(DNSServer).where(DNSServer.duplicate_agent_last_at >= now - DUPLICATE_WINDOW)
            )
        )
        .scalars()
        .all()
    )
    matches: list[tuple[str, str, str, str | None]] = []
    for row in rows:
        if not duplicate_active(row, now):
            continue
        where = f" from {row.duplicate_agent_ip}" if row.duplicate_agent_ip else ""
        message = (
            f"A second DNS agent is claiming server '{row.name}'. Only one is "
            f"served; the other{where} is refused. A cloned VM or a copied agent "
            "state directory keeps the same agent_id: the refused agent answers from "
            "its last cached configuration, so record changes never reach it; stop "
            "it, or clear its state directory so it registers as a server of its "
            "own. A second machine given the same server name gets no configuration "
            "at all: give it a name of its own, and clear its agent state directory "
            "if it has run as this server before. Auto-resolves ten minutes after "
            "the refused agent stops asking."
        )
        matches.append((f"dns_server:{row.id}", f"{row.name} (DNS)", message, None))
    return matches


async def _matching_dhcp_agent_duplicate_instance_subjects(
    db: AsyncSession,
    rule: AlertRule,  # noqa: ARG001
    now: datetime | None = None,
) -> list[tuple[str, str, str, str | None]]:
    """``dhcp_agent_duplicate_instance`` — every DHCP server a second live
    agent process is polling as (#3143). Reads the episode columns the config
    long-poll and registration write when they refuse one; no probing."""
    from app.models.dhcp import DHCPServer  # noqa: PLC0415
    from app.services.agents.instance_ownership import (  # noqa: PLC0415
        DUPLICATE_WINDOW,
        duplicate_active,
    )

    now = now or datetime.now(UTC)
    rows = (
        (
            await db.execute(
                select(DHCPServer).where(
                    DHCPServer.duplicate_agent_last_at >= now - DUPLICATE_WINDOW
                )
            )
        )
        .scalars()
        .all()
    )
    matches: list[tuple[str, str, str, str | None]] = []
    for row in rows:
        if not duplicate_active(row, now):
            continue
        where = f" from {row.duplicate_agent_ip}" if row.duplicate_agent_ip else ""
        message = (
            f"A second DHCP agent is claiming server '{row.name}'. Only one is "
            f"served; the other{where} is refused. A cloned VM or a copied agent "
            "state directory keeps the same agent_id: the refused agent answers from "
            "its last cached configuration, so scope changes never reach it; stop "
            "it, or clear its state directory so it registers as a server of its "
            "own. A second machine given the same server name gets no configuration "
            "at all: give it a name of its own, and clear its agent state directory "
            "if it has run as this server before. Auto-resolves ten minutes after "
            "the refused agent stops asking."
        )
        matches.append((f"dhcp_server:{row.id}", f"{row.name} (DHCP)", message, None))
    return matches


async def _matching_dnssec_multi_signer_subjects(
    db: AsyncSession,
    rule: AlertRule,  # noqa: ARG001
) -> list[tuple[str, str, str, str | None]]:
    """``dnssec_multi_signer`` — every signed zone whose group has more than one
    agent DNS server (#1762). Critical: it is an outage for validating
    resolvers, not an early warning. Auto-resolves when the zone is unsigned
    or the group is back to one server."""
    from app.services.dns.dnssec_signers import (  # noqa: PLC0415
        UNSIGN_ORDER,
        multi_signer_zones,
    )

    matches: list[tuple[str, str, str, str | None]] = []
    for zone, n in await multi_signer_zones(db):
        matches.append(
            (
                str(zone.id),
                zone.name.rstrip("."),
                (
                    f"DNSSEC-signed zone {zone.name.rstrip('.')!r} is served by {n} DNS "
                    f"servers in one group, and each signs it with its own keys. The DS "
                    f"published at the parent matches at most one of them, so validating "
                    f"resolvers that reach another server get SERVFAIL. Keep one server in "
                    f"the group (delete or move the others; disabling a server does not "
                    f"stop it serving the zone), or unsign the zone. {UNSIGN_ORDER}"
                ),
                "critical",
            )
        )
    return matches


async def _matching_dhcp_scope_uncoordinated_subjects(
    db: AsyncSession,
    rule: AlertRule,
    now: datetime | None = None,
) -> list[tuple[str, str, str, str | None]]:
    """``dhcp_scope_uncoordinated`` — every scope the group failover report
    (#1110) marks ``uncoordinated``, in every group with a Windows member.

    ``unknown`` (a member's failover relationships could not be read) is
    deliberately not a match: it is a read failure the panel already shows,
    and paging on it would page on every denied read. Auto-resolves when the
    poll next reads the scope in a relationship, or on one server only.

    Kea groups are added by the two matches below: ``standalone`` (#2969) and
    an HA-mode pair that does not work (#7219).
    """
    from app.models.dhcp import DHCPServer, DHCPServerGroup  # noqa: PLC0415
    from app.services.dhcp.windows_failover_report import (  # noqa: PLC0415
        group_failover_report,
    )

    group_ids = (
        (
            await db.execute(
                select(DHCPServer.server_group_id)
                .where(
                    DHCPServer.driver == "windows_dhcp",
                    DHCPServer.server_group_id.is_not(None),
                )
                .distinct()
            )
        )
        .scalars()
        .all()
    )
    matches: list[tuple[str, str, str, str | None]] = []
    for gid in group_ids:
        group = await db.get(DHCPServerGroup, gid)
        if group is None:
            continue
        report = await group_failover_report(db, group)
        for row in report["scopes"]:
            if row["verdict"] != "uncoordinated":
                continue
            matches.append(
                (
                    f"{group.id}:{row['cidr']}",
                    f"{row['cidr']} ({group.name})",
                    f"DHCP scope {row['cidr']} in server group '{group.name}': {row['detail']}",
                    "critical",
                )
            )
    matches.extend(await _standalone_kea_group_matches(db))
    matches.extend(await _unpaired_kea_group_matches(db, rule, now or datetime.now(UTC)))
    return matches


async def _standalone_kea_group_matches(
    db: AsyncSession,
) -> list[tuple[str, str, str, str | None]]:
    """#2969 — a ``standalone`` group with 2+ Kea members and at least one
    active scope. Scopes belong to the group, so every member renders and
    serves its active ones with no HA hook to coordinate (``standalone`` never
    renders HA). Fixed by setting the group's mode to hot-standby /
    load-balancing, or by leaving one Kea member in the group.

    Kea members only. A group that also has a Windows member is skipped: the
    failover report above already reports each of its scopes uncoordinated
    (a mixed group is, #1110), and a second, group-level event for the same
    fault would page twice. An inactive scope is not rendered into any
    bundle, so it is not served and does not count. A paused server (#182)
    is not counted: the operator is working on it."""
    from app.models.dhcp import DHCPScope, DHCPServer, DHCPServerGroup  # noqa: PLC0415

    kea_count = func.count(DHCPServer.id)
    # Aliased, or the subquery would auto-correlate to the outer DHCPServer
    # join (a Kea row) and never find a Windows member.
    win = aliased(DHCPServer)
    has_windows = (
        select(win.id)
        .where(win.server_group_id == DHCPServerGroup.id, win.driver == "windows_dhcp")
        .exists()
    )
    rows = (
        await db.execute(
            select(DHCPServerGroup.id, DHCPServerGroup.name, kea_count)
            .join(DHCPServer, DHCPServer.server_group_id == DHCPServerGroup.id)
            .where(
                DHCPServerGroup.mode == "standalone",
                DHCPServer.driver == "kea",
                DHCPServer.maintenance_mode.is_(False),
                ~has_windows,
            )
            .group_by(DHCPServerGroup.id, DHCPServerGroup.name)
            .having(kea_count >= 2)
        )
    ).all()
    out: list[tuple[str, str, str, str | None]] = []
    for gid, name, n in rows:
        has_scope = await db.scalar(
            select(DHCPScope.id)
            .where(DHCPScope.group_id == gid, DHCPScope.is_active.is_(True))
            .limit(1)
        )
        if has_scope is None:
            continue
        out.append(
            (
                f"{gid}:standalone",
                f"{name} (standalone)",
                f"DHCP server group '{name}' is standalone but has {n} Kea servers "
                "serving the same scopes with no coordination: each can hand the "
                "same address to a different client. Set the group mode to "
                "hot-standby or load-balancing and an HA Peer URL on each server, "
                "or keep one Kea server in it.",
                "critical",
            )
        )
    return out


def _kea_serves_alone(server: Any, now: datetime) -> bool:
    """#7219 — whether an HA participant is known to hand out addresses without
    its partner. Either its Kea says ``partner-down``, or its agent refused the
    configuration and reports no HA state, so what it still runs has no failover.
    A report older than ``PARTNER_REPORT_MAX_AGE`` says nothing: a server that
    is switched off keeps its last ``ha_state``."""
    from app.services.agents.config_apply import STATUS_REVERTED  # noqa: PLC0415
    from app.services.dhcp.config_bundle import PARTNER_REPORT_MAX_AGE  # noqa: PLC0415

    def _fresh(at: datetime | None) -> bool:
        return at is not None and now - at <= PARTNER_REPORT_MAX_AGE

    if _fresh(server.ha_last_heartbeat_at):
        return server.ha_state == "partner-down"
    return server.config_apply_status == STATUS_REVERTED and _fresh(server.agent_last_seen)


async def _unpaired_kea_group_matches(
    db: AsyncSession,
    rule: AlertRule | None,
    now: datetime,
) -> list[tuple[str, str, str, str | None]]:
    """#7219 — a hot-standby / load-balancing group whose Kea servers serve the
    same scopes on their own: no failover renders (``kea_ha_members``, the rule
    the config bundle follows), or both partners serve alone
    (``_kea_serves_alone``). One partner in ``partner-down`` while the other is
    off or paused is a plain failover, not a match.

    It must hold for ``_DHCP_PAIR_ALONE_GRACE`` before it matches, so a restart
    or a pair being set up stays quiet. The start of that wait is kept in Redis;
    an event that is already open does not wait again.
    """
    from app.models.dhcp import (  # noqa: PLC0415
        HA_MODES,
        DHCPScope,
        DHCPServer,
        DHCPServerGroup,
    )
    from app.services.dhcp.ha_members import kea_ha_members  # noqa: PLC0415

    groups = (
        (await db.execute(select(DHCPServerGroup).order_by(DHCPServerGroup.name))).scalars().all()
    )
    # subject id -> (group name, message), or None where the pair is fine or the
    # group is no pair: that forgets its wait, so a group made a pair again
    # waits anew.
    found: dict[str, tuple[str, str] | None] = {}
    for group in groups:
        subject = f"{group.id}:ha-alone"
        found[subject] = None
        if group.mode not in HA_MODES:
            continue
        servers = list(
            (await db.execute(select(DHCPServer).where(DHCPServer.server_group_id == group.id)))
            .scalars()
            .all()
        )
        kea = [s for s in servers if s.driver == "kea"]
        # A group with a Windows member is the failover report's (#1110).
        if len(kea) < 2 or any(s.driver == "windows_dhcp" for s in servers):
            continue
        has_scope = await db.scalar(
            select(DHCPScope.id)
            .where(DHCPScope.group_id == group.id, DHCPScope.is_active.is_(True))
            .limit(1)
        )
        if has_scope is None:
            continue
        pair = kea_ha_members(group.mode, kea).participants[:2]
        if not pair:
            active = [s for s in kea if not s.maintenance_mode]
            if len(active) < 2:
                continue
            missing = ", ".join(sorted(s.name for s in active if not s.ha_peer_url))
            found[subject] = (
                group.name,
                f"DHCP server group '{group.name}' is {group.mode} but has no failover: "
                f"no HA Peer URL on {missing}. Its {len(active)} Kea servers serve the "
                "same scopes on their own, and each can hand the same address to a "
                "different client. Set an HA Peer URL on each server, or keep one Kea "
                "server in the group.",
            )
        elif all(not s.maintenance_mode and _kea_serves_alone(s, now) for s in pair):
            names = " and ".join(f"'{s.name}'" for s in pair)
            found[subject] = (
                group.name,
                f"DHCP server group '{group.name}' is {group.mode}, but {names} are both "
                "serving without each other (partner-down, or running an old "
                "configuration after refusing the failover one), and each can hand the "
                "same address to a different client. Check that each can reach the "
                "other's HA Peer URL, and each server's configuration status.",
            )

    if not found:
        return []
    open_subjects: set[str] = set()
    if rule is not None:
        open_subjects = set(
            (
                await db.execute(
                    select(AlertEvent.subject_id).where(
                        AlertEvent.rule_id == rule.id,
                        AlertEvent.resolved_at.is_(None),
                        AlertEvent.subject_id.in_(list(found)),
                    )
                )
            )
            .scalars()
            .all()
        )
    waited = await _held_for_dhcp_pair_grace(
        {subject: hit is not None for subject, hit in found.items()}, now
    )
    return [
        (subject, f"{hit[0]} (failover)", hit[1], "critical")
        for subject, hit in found.items()
        if hit is not None and (subject in waited or subject in open_subjects)
    ]


async def _held_for_dhcp_pair_grace(holding: dict[str, bool], now: datetime) -> set[str]:
    """The subjects that have held for ``_DHCP_PAIR_ALONE_GRACE``. Redis keeps
    when each was first seen; one that no longer holds is forgotten. Without
    Redis nothing new has waited long enough."""
    from redis.exceptions import RedisError  # noqa: PLC0415

    from app.config import settings  # noqa: PLC0415
    from app.core.redis_client import (  # noqa: PLC0415
        ANSWER_TIMEOUT_SECONDS,
        make_async_redis,
    )

    held: set[str] = set()
    client = make_async_redis(
        settings.redis_url, decode_responses=True, socket_timeout=ANSWER_TIMEOUT_SECONDS
    )
    try:
        for subject, holds in holding.items():
            key = f"spatium:alerts:dhcp-pair:{subject}"
            if not holds:
                await client.delete(key)
                continue
            await client.set(key, now.isoformat(), nx=True)
            since = await client.get(key)
            # Outlives a few missed passes, not a condition nobody looks at.
            await client.expire(key, _DHCP_PAIR_ALONE_GRACE * 3)
            if since and now - datetime.fromisoformat(since) >= _DHCP_PAIR_ALONE_GRACE:
                held.add(subject)
    except (RedisError, OSError) as exc:
        logger.warning("alert_dhcp_pair_wait_unavailable", error=str(exc))
    finally:
        await client.aclose()
    return held


async def _matching_dhcp_relay_vip_direct_socket_subjects(
    db: AsyncSession,
    rule: AlertRule,
) -> list[tuple[str, str, str, str | None]]:
    """``dhcp_relay_vip_direct_socket`` — every DHCP server group in ``direct``
    socket mode behind the MetalLB relay VIP (#2899).

    Read from the same helper the MetalLB card and the configuration refusals
    use, so the alarm, the card and the 422 cannot disagree. Silent on every
    install without a relay VIP, which is every Compose / plain-k8s install.
    """
    from app.services.dhcp.relay_vip import (  # noqa: PLC0415
        alert_message,
        direct_groups_behind_relay_vip,
        load_relay_vip,
    )

    vip = await load_relay_vip(db)
    if not vip:
        return []
    return [
        (str(g.id), g.name, alert_message(g.name, vip), rule.severity)
        for g in await direct_groups_behind_relay_vip(db, vip)
    ]


async def _matching_dns_blocklist_feed_stale_subjects(
    db: AsyncSession,
    rule: AlertRule,  # noqa: ARG001
    now: datetime | None = None,
) -> list[tuple[str, str, str, str | None]]:
    """``dns_blocklist_feed_stale`` — every enabled feed list whose refresh has
    not succeeded within 3 x its ``update_interval_hours`` (#2313).

    Judged from ``last_success_at`` (``last_synced_at`` moves on failure too).
    A list that has never succeeded is measured from its creation. Interval 0
    (manual refresh) never matches. Auto-resolves on the next good refresh.
    """
    from app.models.dns import DNSBlockList  # noqa: PLC0415
    from app.services.dns.blocklist_feed_health import (  # noqa: PLC0415
        STALE_AFTER_INTERVALS,
        is_feed_stale,
        stale_since,
    )

    now = now or datetime.now(UTC)
    rows = (
        (
            await db.execute(
                select(DNSBlockList).where(
                    DNSBlockList.enabled.is_(True),
                    DNSBlockList.feed_url.is_not(None),
                    DNSBlockList.update_interval_hours > 0,
                )
            )
        )
        .scalars()
        .all()
    )
    matches: list[tuple[str, str, str, str | None]] = []
    for bl in rows:
        if not is_feed_stale(bl, now):
            continue
        since = stale_since(bl)
        age_h = int((now - since).total_seconds() // 3600) if since else 0
        how = (
            f"last refreshed successfully {age_h} h ago"
            if bl.last_success_at
            else f"has never refreshed successfully (created {age_h} h ago)"
        )
        # Fixed text only: the stored fetch error can quote the feed URL, which
        # may carry credentials, and alert events are widely readable/forwarded.
        keep = (
            " A server that renders this list keeps enforcing the entries it last had."
            if bl.last_success_at
            else ""
        )
        err = " The last refresh attempt failed." if bl.last_sync_status == "error" else ""
        matches.append(
            (
                str(bl.id),
                bl.name,
                f"Blocklist feed '{bl.name}' {how}; it refreshes every "
                f"{bl.update_interval_hours} h and is now past "
                f"{STALE_AFTER_INTERVALS} intervals.{keep}{err}",
                "warning",
            )
        )
    return matches


async def _matching_dns_pool_health_stale_subjects(
    db: AsyncSession,
    rule: AlertRule,  # noqa: ARG001
    now: datetime | None = None,
) -> list[tuple[str, str, str, str | None]]:
    """``dns_pool_health_stale`` — one event per enabled pool with at least one
    enabled member whose health verdict is older than 3 x the pool's check
    interval (#2312).

    The pool keeps serving whatever it last decided (fail-open); this is the
    signal that the decision is no longer being refreshed. Auto-resolves when
    the dispatcher runs again and the members are re-checked.
    """
    from app.models.dns import DNSPool  # noqa: PLC0415
    from app.services.dns.pool_health_staleness import (  # noqa: PLC0415
        STALE_AFTER_INTERVALS,
        format_age,
        is_member_check_stale,
        member_check_age_seconds,
    )

    now = now or datetime.now(UTC)
    pools = (
        (await db.execute(select(DNSPool).where(DNSPool.enabled.is_(True)).order_by(DNSPool.name)))
        .scalars()
        .all()
    )
    matches: list[tuple[str, str, str, str | None]] = []
    for pool in pools:
        stale = [m for m in pool.members if is_member_check_stale(pool, m, now)]
        if not stale:
            continue
        oldest = format_age(max((member_check_age_seconds(m, now) or 0) for m in stale))
        serving = [m for m in stale if m.last_check_state == "healthy"]
        consequence = (
            f" {len(serving)} of them last checked healthy and are still being served "
            "(pools fail open), whether or not they are up now."
            if serving
            else ""
        )
        matches.append(
            (
                str(pool.id),
                pool.name,
                f"DNS pool '{pool.name}': {len(stale)} of {len(pool.members)} member(s) have "
                f"not been health-checked for over {STALE_AFTER_INTERVALS} intervals "
                f"({pool.hc_interval_seconds} s each; oldest {oldest} ago). The pool "
                f"health-check task is not running.{consequence}",
                "warning",
            )
        )
    return matches


async def _matching_dns_secondary_transfer_failed_subjects(
    db: AsyncSession,
    rule: AlertRule,
    now: datetime | None = None,
) -> list[tuple[str, str, str, str | None]]:
    """``dns_secondary_transfer_failed`` — one event per secondary server and
    zone whose refresh attempts have been missed ``threshold_percent`` times
    in a row (default 3), or whose copy has expired (#4732).

    The count is an estimate from the secondary's own timers (see
    ``services.dns.secondary_health``), not one the daemon kept, and rndc
    names no reason, so the message does not either. A zone in the Trash, a
    paused or removing server, and a report older than half an hour are not
    read. Auto-resolves when a refresh succeeds.
    """
    from app.services.dns import secondary_health as sh  # noqa: PLC0415

    threshold = max(rule.threshold_percent or sh.DEFAULT_FAILURE_THRESHOLD, 1)
    matches: list[tuple[str, str, str, str | None]] = []
    for h in await sh.load_health(db, now=now, live_only=True):
        if h.state != "expired" and h.failed_attempts < threshold:
            continue
        if h.state == "expired":
            sev = "critical"
            what = "has expired and the server now answers SERVFAIL for it"
        else:
            sev = "warning"
            what = f"has missed about {h.failed_attempts} refresh attempts in a row"
        matches.append(
            (
                f"{h.server_id}:{h.zone_id}",
                f"{h.zone_name} on {h.server_name}",
                f"Secondary '{h.server_name}': zone '{h.zone_name}' {what}. "
                f"It keeps serving its last copy until it expires.",
                sev,
            )
        )
    return matches


async def _matching_dns_secondary_zone_stale_subjects(
    db: AsyncSession,
    rule: AlertRule,
    now: datetime | None = None,
) -> list[tuple[str, str, str, str | None]]:
    """``dns_secondary_zone_stale`` — one event per secondary server and zone
    with no successful refresh within ``threshold_percent`` times the SOA
    refresh (default 3), or whose copy expires within ``threshold_days``
    (default 1), or has not been transferred at all for that long (#4732).
    """
    from app.services.dns import secondary_health as sh  # noqa: PLC0415

    multiple = max(rule.threshold_percent or sh.DEFAULT_STALE_MULTIPLE, 1)
    days = max(rule.threshold_days or sh.DEFAULT_EXPIRY_DAYS, 1)
    matches: list[tuple[str, str, str, str | None]] = []
    for h in await sh.load_health(
        db,
        now=now,
        live_only=True,
        stale_multiple=multiple,
        expiry_window=timedelta(days=days),
    ):
        if h.state in ("expired", "expiring"):
            sev = "critical"
        elif h.state == "stale" or (
            h.state in ("failing", "never_transferred")
            and (h.refresh_age_seconds or 0) > multiple * (h.soa_refresh or 3600)
        ):
            sev = "warning"
        else:
            continue
        matches.append(
            (
                f"{h.server_id}:{h.zone_id}",
                f"{h.zone_name} on {h.server_name}",
                f"Secondary '{h.server_name}': zone '{h.zone_name}' is out of date: {h.detail}.",
                sev,
            )
        )
    return matches


async def _matching_dns_transfer_refused_subjects(
    db: AsyncSession,
    rule: AlertRule,
    now: datetime | None = None,
) -> list[tuple[str, str, str, str | None]]:
    """``dns_transfer_refused`` — one event per zone and client address with at
    least ``threshold_percent`` (default 3) zone-transfer requests refused in
    the last hour (#4495). Auto-resolves once the hour passes quiet."""
    from app.services.dns import zone_transfers as zt  # noqa: PLC0415

    threshold = max(rule.threshold_percent or zt.DEFAULT_REFUSED_THRESHOLD, 1)
    return [
        (
            f"{r.zone_key}:{r.client_ip}",
            f"{r.client_ip} for {r.zone_name}",
            f"{r.count} zone-transfer request(s) for '{r.zone_name}' from {r.client_ip} were "
            f"refused in the last hour by {', '.join(r.server_names)}. The client is not "
            f"allowed to transfer the zone; if it is a secondary of yours, add it to the "
            f"zone's allow-transfer list, otherwise something is probing for the zone.",
            "warning",
        )
        for r in await zt.load_refused_transfers(db, threshold=threshold, now=now)
    ]


async def _matching_dns_transfer_unexpected_client_subjects(
    db: AsyncSession,
    rule: AlertRule,
    now: datetime | None = None,
) -> list[tuple[str, str, str, str | None]]:
    """``dns_transfer_unexpected_client`` — one event per zone and client
    address that completed a transfer in the last day without being one of the
    group's servers or a listed secondary (#4495)."""
    from app.services.dns import zone_transfers as zt  # noqa: PLC0415

    return [
        (
            f"{u.zone_key}:{u.client_ip}",
            f"{u.client_ip} for {u.zone_name}",
            f"{u.client_ip} transferred zone '{u.zone_name}' {u.count} time(s) from "
            f"{', '.join(u.server_names)} and is neither one of the group's servers nor "
            f"in the zone's allow-transfer or also-notify list. Anyone who can reach the "
            f"server may be allowed to read the whole zone.",
            "warning",
        )
        for u in await zt.load_unexpected_transfers(db, now=now)
    ]


async def _matching_dns_delegation_unhealthy_subjects(
    db: AsyncSession,
    rule: AlertRule,
    now: datetime | None = None,
) -> list[tuple[str, str, str, str | None]]:
    """``dns_delegation_unhealthy`` — one event per zone whose latest delegation
    check found a problem (#4736). Delegation errors (a lame nameserver, an NS
    or glue mismatch, a DS the zone does not sign with) are critical; a lone
    warning (a single-NS delegation, a DS not yet published) is a warning.
    ``skipped`` and ``error`` results never fire: they say nothing was compared.
    """
    from app.models.dns import DNSDelegationCheck, DNSZone  # noqa: PLC0415

    rows = (
        await db.execute(
            select(DNSDelegationCheck, DNSZone)
            .join(DNSZone, DNSZone.id == DNSDelegationCheck.zone_id)
            .where(DNSDelegationCheck.status.in_(("unhealthy", "warning")))
        )
    ).all()
    matches: list[tuple[str, str, str, str | None]] = []
    for chk, zone in rows:
        bad = [f for f in chk.findings or [] if f.get("severity") in ("error", "warning")]
        detail = " ".join(str(f.get("message", "")) for f in bad[:3])
        matches.append(
            (
                str(zone.id),
                zone.name,
                f"Delegation of '{zone.name.rstrip('.')}' is unhealthy: {detail}".strip(),
                "critical" if chk.status == "unhealthy" else "warning",
            )
        )
    return matches


def _daemon_degraded_source_text(reason: str) -> str:
    """The closing sentences of an ``agent_daemon_degraded`` message, worded by
    who actually reported (#2962). The agent's own report is the only case in
    which "the agent is heartbeating" is true: a kubelet-sourced verdict (an
    OOM kill, a crash loop) comes from the appliance's supervisor because the
    agent died with its container, and a silent agent is the opposite of
    heartbeating."""
    from app.services.agents.container_oom import (  # noqa: PLC0415
        is_silent_agent_reason,
        reason_source,
    )

    if reason_source(reason) == "supervisor":
        if is_silent_agent_reason(reason):
            lead = (
                "The agent is not heartbeating, so the server reads unreachable, while "
                "its appliance's supervisor still is."
            )
        else:
            lead = (
                "The agent died with its container and cannot report this itself; the "
                "appliance's supervisor reports it from the kubelet's container state."
            )
        return f"{lead} Supervisor reported: {reason}"
    return (
        "The agent is heartbeating, so the server reads reachable and healthy on every "
        "other signal while it is not serving." + (f" Agent reported: {reason}" if reason else "")
    )


async def _matching_agent_daemon_degraded_subjects(
    db: AsyncSession,
    rule: AlertRule,
    now: datetime,
) -> list[tuple[str, str, str, str]]:
    """``agent_daemon_degraded`` — every agent-managed server whose agent
    reports a daemon that is not serving, and has for longer than the grace
    (#1067).

    Reads the ``daemon_*`` columns the two heartbeat handlers write; no
    probing. "Not serving" is ``daemon_state.is_not_serving`` — the same
    classification the server responses publish as ``daemon_not_serving``,
    so this rule and the chip cannot disagree. ``daemon_status_since`` is the
    stamp of the heartbeat that began the current state (a repeated report
    never moves it), so it is the grace clock and no watermark of our own is
    needed. Auto-resolves through ``evaluate_all``'s standard diff the moment
    the agent reports ``ok`` again.

    Not a match: NULL (never reported — a pre-#1061 agent or an agentless
    driver; unknown is not an alarm), a row in operator-set maintenance mode
    (#182: the operator is working on it), and a ``degraded`` that is the
    agent echoing a failed config apply — ``config_apply_*`` from either
    agent, or Kea's ``dhcp4_config_rejected`` / ``dhcp6_…`` from the DHCP
    one. #882's rule already carries each of those, with the severity its
    verdict deserves; firing here too would page twice for one event.
    """
    from app.models.dhcp import DHCPServer  # noqa: PLC0415
    from app.models.dns import DNSServer  # noqa: PLC0415
    from app.services.agents.container_oom import reason_source  # noqa: PLC0415
    from app.services.agents.daemon_state import (  # noqa: PLC0415
        STATUS_OK,
        is_not_serving,
    )

    matches: list[tuple[str, str, str, str]] = []
    for model, kind in ((DNSServer, "DNS"), (DHCPServer, "DHCP")):
        rows = (
            (
                await db.execute(
                    select(model).where(
                        model.daemon_status.is_not(None),
                        model.daemon_status != STATUS_OK,
                        model.maintenance_mode.is_(False),
                    )
                )
            )
            .scalars()
            .all()
        )
        for row in rows:
            if not is_not_serving(row.daemon_status, row.daemon_reason):
                continue
            since = row.daemon_status_since
            if since is None or (now - since) <= _AGENT_DAEMON_DEGRADED_GRACE:
                continue
            reason = (row.daemon_reason or "").strip()
            minutes = int((now - since).total_seconds() // 60)
            # #2962 — "reports" only when the agent said it.
            verb = (
                "reads its daemon as"
                if reason_source(reason) == "supervisor"
                else ("reports its daemon is")
            )
            message = (
                f"{kind} server '{row.name}' {verb} "
                f"{str(row.daemon_status).replace('_', ' ')} and has for {minutes} min "
                f"(since {since.isoformat(timespec='seconds')}). "
                + _daemon_degraded_source_text(reason)
            )
            subject_id = f"{model.__tablename__}:{row.id}"
            matches.append((subject_id, f"{row.name} ({kind})", message, rule.severity))
    return matches


async def _matching_agent_bundle_render_failed_subjects(
    db: AsyncSession,
    rule: AlertRule,  # noqa: ARG001
    now: datetime,
) -> list[tuple[str, str, str, str | None]]:
    """``agent_bundle_render_failed`` — every agent-based DNS server whose
    last bundle render raised, or whose changes have waited longer than
    ``_AGENT_BUNDLE_STALL`` with no render landing (#1111).

    Reads the ``bundle_*`` columns the dirty mark and the render write; no
    probing. Auto-resolves through ``evaluate_all``'s standard diff the
    moment a render succeeds (the store clears the failure columns as a
    group, and clears ``bundle_dirty_at`` once it has caught up). NULL
    status is not a failure: it means never rendered, which on a fresh
    install is the state a few seconds before the first render lands — the
    stall branch is what catches a first render that never comes.
    """
    from app.drivers.dns import AGENTLESS_DRIVERS  # noqa: PLC0415
    from app.models.dns import DNSServer  # noqa: PLC0415
    from app.services.dns.agent_bundle_store import RENDER_STATUS_FAILED  # noqa: PLC0415

    stalled_before = now - _AGENT_BUNDLE_STALL
    rows = (
        (
            await db.execute(
                select(DNSServer).where(
                    DNSServer.is_enabled.is_(True),
                    DNSServer.pending_approval.is_(False),
                    DNSServer.driver.not_in(list(AGENTLESS_DRIVERS)),
                    or_(
                        DNSServer.bundle_render_status == RENDER_STATUS_FAILED,
                        DNSServer.bundle_dirty_at < stalled_before,
                    ),
                )
            )
        )
        .scalars()
        .all()
    )
    matches: list[tuple[str, str, str, str | None]] = []
    for row in rows:
        if row.bundle_watermark is None:
            what = (
                "has never had a config bundle rendered, so it has nothing to apply "
                "and may not be serving what is saved here at all"
            )
            severity = "critical"
        else:
            what = (
                "is still being served its previous bundle; the changes saved since "
                "are live nowhere until a render succeeds"
            )
            severity = "warning"
        if row.bundle_render_status == RENDER_STATUS_FAILED:
            detail = (row.bundle_render_error or "").strip()
            message = (
                f"DNS server '{row.name}': the control plane could not render its "
                f"config bundle and it {what}." + (f" Render error: {detail}" if detail else "")
            )
        else:
            waited = int((now - row.bundle_dirty_at).total_seconds() // 60)
            message = (
                f"DNS server '{row.name}': changes have waited {waited} minutes for a "
                f"config bundle render that has not landed, and it {what}. Check "
                "that a worker consumes the 'bundles' queue and that its renders "
                "are not being killed (memory limit)."
            )
        matches.append(
            (f"{DNSServer.__tablename__}:{row.id}", f"{row.name} (DNS)", message, severity)
        )
    return matches


async def _matching_appliance_heartbeat_stale_subjects(
    db: AsyncSession,
    rule: AlertRule,
    now: datetime,
) -> list[tuple[str, str, str, str]]:
    """Return ``[(subject_id, display, message, severity)]`` for approved
    appliances whose supervisor has stopped heartbeating (#2259).

    Every other appliance rule reads the LAST reported state, so a node
    whose supervisor died keeps looking healthy on every one of them. The
    only signal that is not itself a last-reported value is the age of
    ``last_seen_at``. DNS / DHCP roles were covered indirectly by
    ``server_unreachable``; a control-plane member or observer-only node
    raised nothing at all.

    Skipped: revoked rows, rows that are not ``approved`` (a pending node
    has never been expected to heartbeat) and rows with ``last_seen_at IS
    NULL`` (never heartbeated — an orphan from an aborted pairing, not a
    node that went silent). The subject id is the appliance UUID (36
    chars, inside ``alert_event.subject_id``'s VARCHAR(64)). Resolves on
    its own: the next heartbeat moves ``last_seen_at`` and the node drops
    out of the match set.
    """
    from app.models.appliance import (  # noqa: PLC0415
        APPLIANCE_STATE_APPROVED,
        Appliance,
    )

    cutoff = now - _APPLIANCE_HEARTBEAT_STALE_AFTER
    rows = (
        (
            await db.execute(
                select(Appliance).where(
                    Appliance.state == APPLIANCE_STATE_APPROVED,
                    Appliance.revoked_at.is_(None),
                    Appliance.last_seen_at.is_not(None),
                    Appliance.last_seen_at < cutoff,
                )
            )
        )
        .scalars()
        .all()
    )
    out: list[tuple[str, str, str, str]] = []
    for a in rows:
        seen = a.last_seen_at
        assert seen is not None  # noqa: S101 - filtered above
        if seen.tzinfo is None:
            seen = seen.replace(tzinfo=UTC)
        silent = now - seen
        minutes = int(silent.total_seconds() // 60)
        sev = "critical" if silent >= _APPLIANCE_HEARTBEAT_CRITICAL_AFTER else "warning"
        out.append(
            (
                str(a.id),
                a.hostname,
                f"Appliance {a.hostname} has not heartbeated for {minutes} min "
                f"(last seen {seen.isoformat()}). Its role and service health "
                "shown in Fleet is the last report, not current state.",
                sev,
            )
        )
    return out


async def _matching_postgres_instance_subjects(
    db: AsyncSession,
    rule: AlertRule,
    now: datetime,
) -> list[tuple[str, str, str, str]]:
    """``postgres_instance_unhealthy`` — CNPG instances not Ready or kept aside
    (#6609), or standbys not streaming from the primary, for at least
    :data:`_POSTGRES_INSTANCE_WARN_AFTER` (#2856).

    Reads the same snapshot the Cluster screen renders and runs the same
    ``postgres_instances.evaluate``, so a degraded database row and this
    rule describe one fact. Inert off the appliance and on a cluster with no
    CNPG instances (the compose / plain-Helm Postgres shapes); a single-node
    appliance has one instance, the primary, and can only match on it not
    being Ready.

    Unknown is never a match and never a recovery: a cluster whose pods
    cannot be listed, a primary whose ``pg_stat_replication`` cannot be read
    while standbys exist, or an unreadable clock all raise
    :class:`AlertDataUnavailable`, which holds open events open.

    The duration clock lives in Redis (``postgres_instances``), per instance:
    a pod's own Ready transition time is used when it is earlier, and an
    instance with an open event keeps matching even if the clock was lost,
    so a Redis restart cannot resolve and re-open an event. It then counts
    from no later than the event's ``fired_at``.

    A second copy on one node (#6609) stays until somebody has looked, so it
    is said at once. Its event is its own: the instance's "is not Ready" can
    have been open, or resolved by hand, for weeks before the supervisor told
    what it is.
    """
    from app.services.appliance import postgres_instances as pgi  # noqa: PLC0415

    snap = await _cluster_health_snapshot()
    if snap is None:
        return []
    row = pgi.database_row(snap)
    if row is None:
        if not snap.get("pods_total"):
            # No pod could be listed (RBAC or a blip): we cannot tell "no
            # CNPG here" from "cannot see it".
            raise AlertDataUnavailable("cluster pods not listable; database instances unknown")
        return []
    walsenders = await pgi.read_walsenders(db)
    has_standby = any(i.get("role") == "standby" for i in row.get("instances") or [])
    if walsenders is None and has_standby:
        raise AlertDataUnavailable("pg_stat_replication unreadable on the primary")
    supervisor = await pgi.read_supervisor_verdicts(db, now)
    pgi.apply(row, walsenders, supervisor)
    findings = row.get("findings") or []

    try:
        clocks = await pgi.load_unhealthy_since()
    except Exception as exc:  # noqa: BLE001 - an unreadable clock is "unknown"
        raise AlertDataUnavailable(f"postgres instance clock unreadable: {exc}") from exc

    open_since: dict[str, datetime] = {
        subject_id: fired_at
        for subject_id, fired_at in (
            await db.execute(
                select(AlertEvent.subject_id, AlertEvent.fired_at).where(
                    AlertEvent.rule_id == rule.id,
                    AlertEvent.resolved_at.is_(None),
                )
            )
        ).all()
    }

    new_clocks: dict[str, datetime] = {}
    out: list[tuple[str, str, str, str]] = []
    for f in findings:
        name = f["instance"]
        second = f["kind"] == pgi.KIND_SECOND_COPY
        subject = f"{name}/second-copy" if second else name[:128]
        since = clocks.get(subject, now)
        if f.get("since"):
            try:
                since = min(since, pgi.parse_ts(f["since"]))
            except (TypeError, ValueError):
                pass  # an unparseable kube timestamp just leaves our own clock
        # An open event is a floor on the age: without it a lost clock would
        # rewrite the event's message as "for 0 min (since now)" (#6124).
        fired_at = open_since.get(subject)
        if fired_at is not None:
            since = min(since, fired_at)
        new_clocks[subject] = since
        held = now - since
        if held < _POSTGRES_INSTANCE_WARN_AFTER and fired_at is None and not second:
            continue
        sev = "critical" if held >= _POSTGRES_INSTANCE_CRITICAL_AFTER else "warning"
        no_node = f["kind"] == pgi.KIND_NO_NODE
        node = f.get("node") or ("no node" if no_node else "an unknown node")
        on = "" if no_node else f" on node {node}"
        minutes = max(0, int(held.total_seconds() // 60))
        how_long = f"since {since.isoformat()}"
        if minutes:
            how_long = f"for {minutes} min ({how_long})"
        row_says = "The database row on Cluster → Overview shows the same finding."
        if f.get("advice"):
            what_now = f"{f['advice']} {row_says}"
        else:
            what_now = (
                f"{row_says} A standby that is not replicating leaves the cluster one failure "
                "from losing writes."
            )
        out.append(
            (
                subject,
                f"{name} ({node})",
                f"PostgreSQL instance {name}{on} {f['detail']}, {how_long}. {what_now}",
                sev,
            )
        )

    try:
        await pgi.save_unhealthy_since(new_clocks)
    except Exception as exc:  # noqa: BLE001 - the verdict stands; the clock retries next tick
        logger.info("postgres_instance_clock_save_failed", error=str(exc)[:200])
    return out


async def _matching_firewall_apply_stalled_subjects(
    db: AsyncSession,
    rule: AlertRule,
    now: datetime,
) -> list[tuple[str, str, str, str]]:
    """Return ``[(subject_id, display, message, severity)]`` for appliances
    whose control-plane-rendered firewall ruleset hasn't been applied by the
    host runner past the grace window (#285 Phase 2d).

    Gates hard on ``applied_status`` so it never false-fires:

    * ``error:*`` → the node's own *applied-error* state (distinct chip), not
      a stall.
    * ``reverted`` → a deliberate auto-revert (2c); alarming would never
      resolve since ``applied_hash != rendered_hash`` permanently.
    * only an ``ok`` node with a real ``rendered != applied`` mismatch counts.

    The grace is anchored on a ``stalled_since`` watermark the matcher stamps
    on first observation (and clears on convergence / a non-ok status), so a
    normal one-heartbeat render→apply lag never alarms and a converged node
    auto-resolves via ``evaluate_all``'s ``open_by_subject`` diff. The session
    commit at the end of ``evaluate_all`` persists the watermark mutations.
    """
    from app.models.appliance import Appliance  # noqa: PLC0415
    from app.models.firewall import FirewallApplyState  # noqa: PLC0415
    from app.models.settings import PlatformSettings  # noqa: PLC0415

    # #2794 — with enforcement off nothing is expected of the node; a stale
    # rendered_hash must not keep the alarm open.
    enforced = (
        await db.execute(select(PlatformSettings.firewall_enabled).where(PlatformSettings.id == 1))
    ).scalar_one_or_none()
    if not enforced:
        return []

    rows = (
        await db.execute(
            select(FirewallApplyState, Appliance)
            .join(Appliance, Appliance.id == FirewallApplyState.appliance_id)
            .where(Appliance.revoked_at.is_(None))
            .where(FirewallApplyState.rendered_hash.is_not(None))
        )
    ).all()

    matches: list[tuple[str, str, str, str]] = []
    for st, a in rows:
        converged = st.applied_hash == st.rendered_hash
        if converged or st.applied_status != "ok":
            # Not stalled (in sync, or an error/reverted state owns its own
            # signal) — clear the watermark so a later genuine stall starts a
            # fresh grace clock.
            if st.stalled_since is not None:
                st.stalled_since = None
            continue
        # ok-status node with a genuine mismatch.
        if st.stalled_since is None:
            st.stalled_since = now  # first observation — start the grace clock
            continue
        if (now - st.stalled_since) <= _FIREWALL_STALE_GRACE:
            continue  # still within grace — the normal render→apply lag
        # Sustained mismatch → fire. Cross-reference the Wave-E watchdog
        # (last_seen_at) so the operator knows whether the supervisor itself
        # is wedged or just the host firewall runner is the laggard.
        seen = a.last_seen_at
        if seen is not None and (now - seen) > _FIREWALL_STALE_GRACE:
            cause = f"the supervisor heartbeat is stale (last seen {seen.isoformat()})"
        else:
            cause = (
                "the supervisor is heartbeating but the host firewall runner "
                "hasn't applied the rendered ruleset"
            )
        message = (
            f"Firewall drift on {a.hostname}: control plane rendered "
            f"{st.rendered_hash[:12] if st.rendered_hash else 'none'} but the node "
            f"last applied {st.applied_hash[:12] if st.applied_hash else 'none'} — {cause}. "
            f"Check `journalctl -u spatium-firewall-reload` on the node."
        )
        matches.append((str(a.id), a.hostname, message, rule.severity))
    return matches


async def _matching_appliance_storage_subjects(
    db: AsyncSession,
    rule: AlertRule,
) -> list[tuple[str, str, str, str]]:
    """Return ``[(subject_id, display, message, severity)]`` for appliances
    whose storage redundancy is degraded (#999 Part A).

    Reads the ``storage`` block the supervisor folds into its
    ``cluster_health`` JSONB and classifies it through
    ``services/appliance/storage_health.evaluate_storage`` — the same
    function the ``find_appliance_storage`` copilot tool and the Cluster
    screen's chip derive from, so an operator can never be told two
    different things about one array.

    Silent on three groups, each for its own reason:

    * **Revoked appliances** — a decommissioned box's array is not an
      operational problem, matching ``secret_expiring``'s treatment of
      revoked rows.
    * **Supervisors too old to report** — no ``storage`` key at all is
      UNKNOWN. Firing would be a guess; treating it as healthy would be
      a lie. It is simply not a match.
    * **Nodes with no arrays and no multipath** — the ordinary
      single-disk appliance, which reports an empty snapshot.

    **A reading that DISAPPEARS is handled differently from one that was
    never there**, and this is the subtle half. ``evaluate_all``
    resolves every open event whose subject is absent from a pass, so
    "not a match" means "recovered". An A/B slot rollback to a
    pre-#999 supervisor would therefore auto-resolve a live critical
    degraded-array event — announcing a recovery that did not happen, on
    a node whose mirror is still one disk from data loss. So an
    appliance that has an OPEN event for this rule and no current
    reading is re-matched at its existing severity, which the caller
    treats as a complete no-op (it never downgrades and never
    re-delivers on an unchanged severity) and which keeps the event
    standing until a real reading decides. That is per-subject what
    ``AlertDataUnavailable`` is per-rule; raising instead would make the
    whole rule inert across the fleet for as long as one old supervisor
    exists.

    One event per appliance rather than per array: the subject is the
    box, and an operator dealing with two degraded arrays on one node is
    dealing with one node. The message names every finding, worst first.
    """
    from app.models.alerts import AlertEvent  # noqa: PLC0415
    from app.models.appliance import (  # noqa: PLC0415
        APPLIANCE_STATE_APPROVED,
        Appliance,
    )
    from app.services.appliance.storage_health import (  # noqa: PLC0415
        evaluate_storage,
        worst_severity,
    )

    rows = list(
        (
            await db.execute(
                select(Appliance).where(
                    Appliance.revoked_at.is_(None),
                    Appliance.state == APPLIANCE_STATE_APPROVED,
                )
            )
        )
        .scalars()
        .all()
    )

    open_severity_by_subject: dict[str, str] = {
        ev.subject_id: ev.severity
        for ev in (
            await db.execute(
                select(AlertEvent).where(
                    AlertEvent.rule_id == rule.id,
                    AlertEvent.resolved_at.is_(None),
                )
            )
        )
        .scalars()
        .all()
    }

    matches: list[tuple[str, str, str, str]] = []
    for a in rows:
        subject_id = str(a.id)
        ch = a.cluster_health if isinstance(a.cluster_health, dict) else {}
        storage = ch.get("storage")
        if not isinstance(storage, dict):
            held = open_severity_by_subject.get(subject_id)
            if held is None:
                continue  # never reported — UNKNOWN, not healthy, not an alarm
            # Had a reading, lost it. Hold the open event rather than
            # resolving it into a false recovery.
            matches.append(
                (
                    subject_id,
                    a.hostname,
                    f"Storage on {a.hostname} can no longer be read — the "
                    "supervisor has stopped reporting array state (it may have "
                    "been rolled back to a slot that predates storage "
                    "monitoring). The last known state is left standing "
                    "because unknown is not recovered.",
                    held,
                )
            )
            continue
        findings = evaluate_storage(storage)
        if not findings:
            continue
        severity = worst_severity(findings) or rule.severity
        detail = " ".join(f.detail for f in findings)
        matches.append(
            (
                subject_id,
                a.hostname,
                f"Storage on {a.hostname}: {detail}",
                severity,
            )
        )
    return matches


async def _matching_appliance_disk_health_subjects(
    db: AsyncSession,
    rule: AlertRule,
    disk_rule: str,
    wear_threshold: int,
) -> list[tuple[str, str, str, str]]:
    """Shared body of the two #4731 disk matchers.

    ``disk_rule`` is ``smart`` or ``wear`` (``disk_health.RULE_*``);
    ``wear_threshold`` is only the wear rule's own parameter, passed in so
    the SMART rule never reads a column it does not declare. Reads the
    ``disk_health`` block the supervisor folds into ``cluster_health`` and
    classifies it through ``services/appliance/disk_health.evaluate_disks``,
    the function behind the Fleet chip and the copilot tool.

    Silent on revoked / unapproved rows, on supervisors that never reported
    (UNKNOWN, not healthy) and on disks that hide SMART ("not available" is
    not a finding). A reading that DISAPPEARS or goes stale (the hourly
    collector stopped) holds an OPEN event at its existing severity instead
    of resolving it: ``evaluate_all`` resolves every subject a pass leaves
    out, and unknown is not recovered. Same hold as
    ``appliance_storage_degraded``.
    """
    from app.models.alerts import AlertEvent  # noqa: PLC0415
    from app.models.appliance import (  # noqa: PLC0415
        APPLIANCE_STATE_APPROVED,
        Appliance,
    )
    from app.services.appliance import disk_health  # noqa: PLC0415

    rows = list(
        (
            await db.execute(
                select(Appliance).where(
                    Appliance.revoked_at.is_(None),
                    Appliance.state == APPLIANCE_STATE_APPROVED,
                )
            )
        )
        .scalars()
        .all()
    )
    open_severity_by_subject: dict[str, str] = {
        ev.subject_id: ev.severity
        for ev in (
            await db.execute(
                select(AlertEvent).where(
                    AlertEvent.rule_id == rule.id,
                    AlertEvent.resolved_at.is_(None),
                )
            )
        )
        .scalars()
        .all()
    }
    matches: list[tuple[str, str, str, str]] = []
    for a in rows:
        subject_id = str(a.id)
        ch = a.cluster_health if isinstance(a.cluster_health, dict) else {}
        block = ch.get("disk_health")
        if not disk_health.is_current(block):
            held = open_severity_by_subject.get(subject_id)
            if held is None:
                continue  # never reported / not current: UNKNOWN, not an alarm
            matches.append(
                (
                    subject_id,
                    a.hostname,
                    f"Disk health on {a.hostname} can no longer be read: the SMART "
                    "collector has stopped reporting (it may have been rolled back "
                    "to a slot that predates it). The open alert is left standing "
                    "because unknown is not recovered.",
                    held,
                )
            )
            continue
        findings = disk_health.evaluate_disks(block, wear_threshold=wear_threshold, rule=disk_rule)
        if not findings:
            continue
        severity = disk_health.worst_severity(findings) or rule.severity
        detail = " ".join(f.detail for f in findings)
        matches.append((subject_id, a.hostname, f"Disks on {a.hostname}: {detail}", severity))
    return matches


async def _matching_appliance_disk_smart_subjects(
    db: AsyncSession,
    rule: AlertRule,
) -> list[tuple[str, str, str, str]]:
    """``appliance_disk_smart_failing`` (#4731)."""
    return await _matching_appliance_disk_health_subjects(
        db, rule, "smart", DEFAULT_DISK_WEAR_THRESHOLD
    )


async def _matching_appliance_disk_wear_subjects(
    db: AsyncSession,
    rule: AlertRule,
) -> list[tuple[str, str, str, str]]:
    """``appliance_disk_wear_high`` (#4731)."""
    # ``is not None``, not ``or``: 0 is a legitimate (if loud) threshold.
    threshold = (
        int(rule.threshold_percent)
        if rule.threshold_percent is not None
        else DEFAULT_DISK_WEAR_THRESHOLD
    )
    return await _matching_appliance_disk_health_subjects(db, rule, "wear", threshold)


def _var_usage(cluster_health: Any) -> tuple[int, int] | None:
    """``(used_bytes, total_bytes)`` of a node's ``/var`` from its reported
    ``host_disk_partitions``, or None when there is no usable reading.

    None means UNKNOWN (key absent, no ``/var`` entry, a non-integer, a
    boolean, a zero total, a used figure outside ``0..total``), never empty
    and never full. The upgrade pre-flight's ``_node_var_free_bytes`` reads
    the same entry with the same type checks, and parts from this only on
    readings a supervisor never sends (``read_host_disk_partitions`` reports
    one ``/var``, ``used = blocks - bfree`` of ``total = blocks``): it takes a
    used figure outside ``0..total`` (one above the total as no free space),
    and it reads on past a malformed ``/var`` entry to a later one. On every
    reading a supervisor can send, the two agree about one node.
    """
    if not isinstance(cluster_health, dict):
        return None
    parts = cluster_health.get("host_disk_partitions")
    if not isinstance(parts, list):
        return None
    for p in parts:
        if not isinstance(p, dict) or p.get("mount") != "/var":
            continue
        total, used = p.get("total_bytes"), p.get("used_bytes")
        if (
            isinstance(total, int)
            and isinstance(used, int)
            and not isinstance(total, bool)
            and not isinstance(used, bool)
            and total > 0
            and 0 <= used <= total
        ):
            return used, total
        return None
    return None


async def _matching_appliance_disk_usage_subjects(
    db: AsyncSession,
    rule: AlertRule,
    now: datetime,
) -> list[tuple[str, str, str, str]]:
    """Return ``[(subject_id, display, message, severity)]`` for appliances
    whose ``/var`` data partition is filling (#2240).

    Reads the ``host_disk_partitions`` the supervisor folds into its
    ``cluster_health`` (#402), the reading behind the Cluster overview's node
    cards and the upgrade pre-flight's headroom check. Warning at the rule's
    ``threshold_percent`` (default :data:`_APPLIANCE_DISK_USAGE_DEFAULT_PCT`),
    critical at :data:`_APPLIANCE_DISK_CRITICAL_PCT` whatever the threshold
    (see ``RULE_TYPE_APPLIANCE_DISK_USAGE``).

    Silent where there is no reading: revoked and unapproved rows, and a
    supervisor that reports no usable ``/var``. A reading that DISAPPEARS, or
    one older than :data:`_APPLIANCE_DISK_REPORT_MAX_AGE` (the node stopped
    heartbeating, and its last ``cluster_health`` is all that is left), opens
    nothing new. If it already has an OPEN event, the appliance is re-matched
    at that event's severity, which ``evaluate_all`` treats as a no-op (it
    never downgrades and never re-delivers an unchanged severity), so the
    event stands until a fresh reading decides: ``evaluate_all`` resolves
    every subject a pass leaves out, and unknown is not recovered. The same
    hold ``appliance_storage_degraded`` applies; ``appliance_heartbeat_stale``
    reports the silence itself.
    """
    from app.models.alerts import AlertEvent  # noqa: PLC0415
    from app.models.appliance import (  # noqa: PLC0415
        APPLIANCE_STATE_APPROVED,
        Appliance,
    )

    # ``is not None``, not ``or``: 0 is a legitimate (if loud) threshold that
    # matches every node reporting ``/var``, and ``or`` would rewrite it to 80.
    threshold = float(
        rule.threshold_percent
        if rule.threshold_percent is not None
        else _APPLIANCE_DISK_USAGE_DEFAULT_PCT
    )
    rows = list(
        (
            await db.execute(
                select(Appliance).where(
                    Appliance.revoked_at.is_(None),
                    Appliance.state == APPLIANCE_STATE_APPROVED,
                )
            )
        )
        .scalars()
        .all()
    )
    open_severity_by_subject: dict[str, str] = {
        ev.subject_id: ev.severity
        for ev in (
            await db.execute(
                select(AlertEvent).where(
                    AlertEvent.rule_id == rule.id,
                    AlertEvent.resolved_at.is_(None),
                )
            )
        )
        .scalars()
        .all()
    }

    cutoff = now - _APPLIANCE_DISK_REPORT_MAX_AGE
    matches: list[tuple[str, str, str, str]] = []
    for a in rows:
        subject_id = str(a.id)
        seen = a.last_seen_at
        if seen is not None and seen.tzinfo is None:
            seen = seen.replace(tzinfo=UTC)
        fresh = seen is not None and seen >= cutoff
        usage = _var_usage(a.cluster_health) if fresh else None
        if usage is None:
            held = open_severity_by_subject.get(subject_id)
            if held is None:
                continue  # no reading: UNKNOWN, not healthy, not an alarm
            if not fresh:
                since = seen.isoformat() if seen is not None else "never"
                why = (
                    f"The supervisor on {a.hostname} has not reported /var for over "
                    f"{int(_APPLIANCE_DISK_REPORT_MAX_AGE.total_seconds() // 60)} min "
                    f"(last heartbeat: {since}), so its last reading says nothing "
                    "about now."
                )
            else:
                why = (
                    f"/var on {a.hostname} can no longer be read: the supervisor has "
                    "stopped reporting its partitions (it may have been rolled back "
                    "to a slot that predates them)."
                )
            matches.append(
                (
                    subject_id,
                    a.hostname,
                    f"{why} The open alert is left standing because unknown is not " "recovered.",
                    held,
                )
            )
            continue
        used, total = usage
        pct = used * 100 / total
        size = f"{_fmt_bytes(used)} of {_fmt_bytes(total)}"
        held_sev = open_severity_by_subject.get(subject_id)
        if pct >= _APPLIANCE_DISK_CRITICAL_PCT:
            matches.append(
                (
                    subject_id,
                    a.hostname,
                    f"/var on {a.hostname} is {pct:.0f}% full ({size}), at or near "
                    "the kubelet's eviction line: from about 90% used the kubelet "
                    "is down to its last 5% of free space (ext4 keeps another 5% "
                    "for root) and evicts pods, the control plane's among them, "
                    "until space is freed. Free space or grow the data disk now.",
                    "critical",
                )
            )
        elif pct >= threshold:
            matches.append(
                (
                    subject_id,
                    a.hostname,
                    f"/var on {a.hostname} is {pct:.0f}% full ({size}), at or above "
                    f"the rule's {_thr(threshold, '.0f')}% threshold. The alert turns critical "
                    f"at {_APPLIANCE_DISK_CRITICAL_PCT}% used, a few points before the "
                    "kubelet starts evicting pods (at about 90%); free space or grow "
                    "the data disk before then.",
                    "warning",
                )
            )
        elif held_sev is not None and pct >= _pct_resolve_floor(threshold):
            # Below the line but inside the resolve margin: an open event
            # stands (at its own severity, which evaluate_all never lowers)
            # instead of resolving and re-opening as /var hovers (#2778).
            matches.append(
                (
                    subject_id,
                    a.hostname,
                    f"/var on {a.hostname} is {pct:.0f}% full ({size}), below the "
                    f"rule's {_thr(threshold, '.0f')}% threshold but not yet under "
                    f"{_thr(_pct_resolve_floor(threshold), '.0f')}%; the alert resolves "
                    "below that.",
                    held_sev,
                )
            )
    return matches


async def _evaluate_circuit_status_changed_rule(
    db: AsyncSession,
    rule: AlertRule,
    now: datetime,
) -> tuple[int, int, int, int, int]:
    """``circuit_status_changed`` — fires once when a circuit's status
    transitions into ``suspended`` or ``decom``.

    The router stamps ``previous_status`` + ``last_status_change_at``
    on every status update (see
    ``backend/app/api/v1/circuits/router.py:_stamp_status_transition``)
    so this evaluator just keys events on ``last_status_change_at``:
    a new firing is keyed by the timestamp, and the most recent event
    for the subject latches that timestamp into
    ``last_observed_value.changed_at``. If we see a row whose current
    timestamp doesn't match the latched one we have a fresh transition
    to fire on. Auto-resolves after ``_TRANSITION_AUTO_RESOLVE_DAYS``.

    Routine ``active`` ↔ ``pending`` flips during commissioning are
    intentionally excluded — only the ``suspended`` / ``decom`` states
    surface to the operator.
    """
    targets = await audit_forward._load_targets()  # noqa: SLF001

    opened = 0
    resolved = 0
    delivered_syslog = 0
    delivered_webhook = 0
    delivered_smtp = 0

    # All open events for this rule, keyed by subject.
    open_res = await db.execute(
        select(AlertEvent).where(
            AlertEvent.rule_id == rule.id,
            AlertEvent.resolved_at.is_(None),
        )
    )
    open_events = list(open_res.scalars().all())
    open_by_subject: dict[str, AlertEvent] = {ev.subject_id: ev for ev in open_events}

    # Auto-resolve old open events.
    cutoff = now - timedelta(days=_TRANSITION_AUTO_RESOLVE_DAYS)
    for ev in list(open_events):
        if ev.fired_at < cutoff:
            ev.resolved_at = now
            resolved += 1
            del open_by_subject[ev.subject_id]

    # Most recent event (open or resolved) per subject — needed so we
    # can compare its latched ``changed_at`` against the row's current
    # ``last_status_change_at``. Without that, every evaluation pass
    # would re-fire on the same transition.
    last_event_res = await db.execute(
        select(AlertEvent).where(AlertEvent.rule_id == rule.id).order_by(AlertEvent.fired_at.desc())
    )
    last_event_by_subject: dict[str, AlertEvent] = {}
    for ev in last_event_res.scalars().all():
        if ev.subject_id not in last_event_by_subject:
            last_event_by_subject[ev.subject_id] = ev

    rows = (await db.execute(select(Circuit).where(Circuit.deleted_at.is_(None)))).scalars().all()
    for c in rows:
        subject_id = str(c.id)
        if c.last_status_change_at is None:
            continue
        if c.status not in _CIRCUIT_STATUS_CHANGE_DESTS:
            continue

        # An open event for this subject describes ONE transition. While
        # it still matches the circuit's current transition there is
        # nothing new to say; once the circuit has moved again
        # (suspended → decom) the open event is superseded: resolve it
        # and fall through to report the current transition (#2747).
        open_ev = open_by_subject.get(subject_id)
        if open_ev is not None:
            open_latched = (
                open_ev.last_observed_value.get("changed_at")
                if isinstance(open_ev.last_observed_value, dict)
                else None
            )
            if open_latched is None or open_latched == c.last_status_change_at.isoformat():
                continue
            open_ev.resolved_at = now
            resolved += 1
            del open_by_subject[subject_id]

        # If the most recent event already latched this exact
        # ``last_status_change_at``, we've already fired for it.
        prior_event = last_event_by_subject.get(subject_id)
        if prior_event is not None and isinstance(prior_event.last_observed_value, dict):
            latched = prior_event.last_observed_value.get("changed_at")
            if latched == c.last_status_change_at.isoformat():
                continue

        from_label = c.previous_status or "<unset>"
        to_label = c.status
        message = f"Circuit {c.name} status: {from_label} → {to_label}"

        event = AlertEvent(
            rule_id=rule.id,
            subject_type="circuit",
            subject_id=subject_id,
            subject_display=c.name,
            severity=rule.severity,
            message=message,
            fired_at=now,
            last_observed_value={
                "from": c.previous_status,
                "to": c.status,
                "changed_at": c.last_status_change_at.isoformat(),
            },
        )
        db.add(event)
        await db.flush()
        ds, dw, dm = await _deliver_or_defer(rule, event, targets)
        event.delivered_syslog = ds
        event.delivered_webhook = dw
        event.delivered_smtp = dm
        opened += 1
        if ds:
            delivered_syslog += 1
        if dw:
            delivered_webhook += 1
        if dm:
            delivered_smtp += 1

    return opened, resolved, delivered_syslog, delivered_webhook, delivered_smtp


# ── Service catalog rule evaluators ─────────────────────────────────


async def _matching_service_term_expiring_subjects(
    db: AsyncSession,
    rule: AlertRule,
    now: datetime,
) -> list[tuple[str, str, str, str]]:
    """Return ``[(subject_id, display, message, severity)]`` for the
    ``service_term_expiring`` rule type. Mirrors the
    ``circuit_term_expiring`` shape — same severity escalation, same
    ``decom`` / soft-delete exclusions.
    """
    threshold_days = rule.threshold_days or _DEFAULT_EXPIRING_THRESHOLD_DAYS
    cutoff = (now + timedelta(days=threshold_days)).date()

    rows = (
        (
            await db.execute(
                select(NetworkService)
                .where(NetworkService.deleted_at.is_(None))
                .where(NetworkService.status != "decom")
                .where(NetworkService.term_end_date.is_not(None))
                .where(NetworkService.term_end_date <= cutoff)
            )
        )
        .scalars()
        .all()
    )

    matches: list[tuple[str, str, str, str]] = []
    today = now.date()
    for s in rows:
        if s.term_end_date is None:
            continue
        days_to_expiry = (s.term_end_date - today).days
        sev = _escalate_severity_for_expiring(
            rule.severity,
            threshold_days=threshold_days,
            days_to_expiry=days_to_expiry,
        )
        # The end date is inclusive: the term is still running on it.
        if days_to_expiry < 0:
            descriptor = "term has expired"
        elif days_to_expiry == 0:
            descriptor = "term expires today"
        elif days_to_expiry == 1:
            descriptor = "term expires tomorrow"
        else:
            descriptor = f"term expires in {days_to_expiry} day(s)"
        message = (
            f"Service {s.name} {descriptor} "
            f"(term_end_date {s.term_end_date.isoformat()}, threshold "
            f"{_thr(threshold_days)} d)"
        )
        matches.append((str(s.id), s.name, message, sev))
    return matches


async def _matching_decom_expiring_subjects(
    db: AsyncSession,
    rule: AlertRule,
    now: datetime,
) -> list[tuple[str, str, str, str]]:
    """Return ``[(subject_id, display, message, severity)]`` for the
    ``decom_expiring`` rule type (issue #46). Mirrors the
    ``service_term_expiring`` shape — same severity escalation, same
    soft-delete exclusion. A past-due decom date (negative days)
    surfaces a "decommission overdue" message at critical severity.
    """
    threshold_days = rule.threshold_days or _DEFAULT_EXPIRING_THRESHOLD_DAYS
    cutoff = (now + timedelta(days=threshold_days)).date()

    rows = (
        (
            await db.execute(
                select(Subnet)
                .where(Subnet.deleted_at.is_(None))
                .where(Subnet.decom_date.is_not(None))
                .where(Subnet.decom_date <= cutoff)
            )
        )
        .scalars()
        .all()
    )

    matches: list[tuple[str, str, str, str]] = []
    today = now.date()
    for s in rows:
        if s.decom_date is None:
            continue
        days_to_expiry = (s.decom_date - today).days
        sev = _escalate_severity_for_expiring(
            rule.severity,
            threshold_days=threshold_days,
            days_to_expiry=days_to_expiry,
        )
        display = s.name or s.network
        if days_to_expiry < 0:
            descriptor = f"decommission is {-days_to_expiry} day(s) overdue"
        elif days_to_expiry == 0:
            descriptor = "is scheduled for decommission today"
        elif days_to_expiry == 1:
            descriptor = "is scheduled for decommission tomorrow"
        else:
            descriptor = f"is scheduled for decommission in {days_to_expiry} day(s)"
        message = (
            f"Subnet {display} {descriptor} "
            f"(decom_date {s.decom_date.isoformat()}, threshold {_thr(threshold_days)} d)"
        )
        matches.append((str(s.id), display, message, sev))
    return matches


async def _matching_subnet_capacity_forecast_subjects(
    db: AsyncSession,
    rule: AlertRule,
) -> list[tuple[str, str, str]]:
    """``[(subject_id, display, message)]`` for ``subnet_capacity_forecast``
    (issue #43): subnets whose utilisation trend reaches 100 % within
    ``rule.threshold_days``. One batched regression for every subnet."""
    from app.services.ipam.capacity_forecast import compute_capacity_forecasts

    threshold_days = (
        int(rule.threshold_days)
        if rule.threshold_days is not None
        else _CAPACITY_FORECAST_DEFAULT_DAYS
    )
    matches: list[tuple[str, str, str]] = []
    for f in await compute_capacity_forecasts(db):
        if f.days_to_full > threshold_days:
            continue
        display = f.network + (f" — {f.name}" if f.name else "")
        message = (
            f"Subnet {display} is projected to be full in {f.days_to_full} day(s) "
            f"({f.forecast_full_date.isoformat()}; now {f.utilization_percent:.1f}%, "
            f"+{f.slope_percent_per_day:.2f} points/day, threshold {_thr(threshold_days)} d)"
        )
        matches.append((str(f.subnet_id), display, message))
    return matches


async def _matching_subnet_hold_expiring_subjects(
    db: AsyncSession,
    rule: AlertRule,
    now: datetime,
) -> list[tuple[str, str, str, str]]:
    """Return ``[(subject_id, display, message, severity)]`` for the
    ``subnet_hold_expiring`` rule type (#4492). Only ``active`` holds with an
    ``expires_at`` count; a hold past its expiry is still holding, so it is
    reported as overdue at critical severity."""
    threshold_days = rule.threshold_days or _DEFAULT_EXPIRING_THRESHOLD_DAYS
    cutoff = now + timedelta(days=threshold_days)

    rows = (
        (
            await db.execute(
                select(SubnetHold)
                .where(SubnetHold.status == "active")
                .where(SubnetHold.expires_at.is_not(None))
                .where(SubnetHold.expires_at <= cutoff)
            )
        )
        .scalars()
        .all()
    )

    matches: list[tuple[str, str, str, str]] = []
    for h in rows:
        if h.expires_at is None:
            continue
        expires = h.expires_at if h.expires_at.tzinfo else h.expires_at.replace(tzinfo=UTC)
        days_to_expiry = (expires.date() - now.date()).days
        sev = _escalate_severity_for_expiring(
            rule.severity,
            threshold_days=threshold_days,
            days_to_expiry=days_to_expiry,
        )
        network = str(h.network)
        if expires <= now:
            descriptor = "expired and is still holding the CIDR"
        elif days_to_expiry == 0:
            descriptor = "expires today"
        elif days_to_expiry == 1:
            descriptor = "expires tomorrow"
        else:
            descriptor = f"expires in {days_to_expiry} day(s)"
        reason = f" ({h.reason})" if h.reason else ""
        message = (
            f"Hold on {network}{reason} {descriptor} "
            f"(expires_at {expires.date().isoformat()}, threshold {_thr(threshold_days)} d)"
        )
        matches.append((str(h.id), network, message, sev))
    return matches


async def _matching_service_resource_orphaned_subjects(
    db: AsyncSession,
    rule: AlertRule,  # noqa: ARG001 — symmetry with sibling evaluators
) -> list[tuple[str, str, str]]:
    """Every ``NetworkServiceResource`` join row whose target row no
    longer exists or is soft-deleted.

    The subject_id is the join row's own PK (not the missing target's
    ID) so that detaching the orphan link resolves the alert via the
    standard "subject no longer matches" branch in ``evaluate_all``.

    Soft-deleted services are skipped — their join rows are
    intentionally preserved during the trash window so a restore
    brings the bundle back intact, and surfacing alerts for them while
    they're in the trash bin would just be noise.
    """
    rows = (
        await db.execute(
            select(NetworkServiceResource, NetworkService.name)
            .join(
                NetworkService,
                NetworkServiceResource.service_id == NetworkService.id,
            )
            .where(NetworkService.deleted_at.is_(None))
        )
    ).all()

    matches: list[tuple[str, str, str]] = []
    for link, svc_name in rows:
        # ``overlay_network`` is reserved for #95 and the router blocks
        # attach attempts, so no orphan is possible. If a row somehow
        # exists, treat it as orphaned so the operator notices.
        model = _ORPHAN_RESOURCE_MODELS.get(link.resource_kind)
        if model is None:
            display = f"{svc_name}::{link.resource_kind}::{link.resource_id}"
            message = (
                f"Service {svc_name!r} has a resource link of unknown kind "
                f"{link.resource_kind!r} — manual review needed"
            )
            matches.append((str(link.id), display, message))
            continue

        target = await db.get(model, link.resource_id)
        is_orphan = target is None or getattr(target, "deleted_at", None) is not None
        if not is_orphan:
            continue

        display = f"{svc_name}::{link.resource_kind}::{link.resource_id}"
        message = (
            f"Service {svc_name!r} references {link.resource_kind} "
            f"{link.resource_id} but the target row no longer exists — "
            f"detach or re-attach to resolve"
        )
        matches.append((str(link.id), display, message))
    return matches


# ── Compliance change rule evaluator ────────────────────────────────


async def _resolve_compliance_subnet(
    db: AsyncSession,
    *,
    resource_type: str,
    resource_id: str,
    old_value: dict[str, Any] | None,
) -> Subnet | None:
    """Map an audit_log row's ``(resource_type, resource_id)`` back to
    the Subnet whose classification flags should be consulted.

    For ``subnet`` rows the resource itself IS the subnet. For
    ``ip_address`` and ``dhcp_scope`` rows we look up the live row to
    find its ``subnet_id``. On ``delete`` actions the live row is gone,
    so we fall back to the audit's ``old_value`` JSON if it carried a
    ``subnet_id``. Returns None when the subnet can't be identified
    — caller will skip the row.
    """
    try:
        rid_uuid = uuid.UUID(resource_id)
    except (ValueError, TypeError):
        return None

    if resource_type == "subnet":
        return await db.get(Subnet, rid_uuid)

    if resource_type == "ip_address":
        ip = await db.get(IPAddress, rid_uuid)
        if ip is not None:
            return await db.get(Subnet, ip.subnet_id)
        # Deleted — look in old_value.
        if old_value and "subnet_id" in old_value:
            try:
                sid = uuid.UUID(str(old_value["subnet_id"]))
            except (ValueError, TypeError):
                return None
            return await db.get(Subnet, sid)
        return None

    if resource_type == "dhcp_scope":
        scope = await db.get(DHCPScope, rid_uuid)
        if scope is not None and scope.subnet_id is not None:
            return await db.get(Subnet, scope.subnet_id)
        if old_value and "subnet_id" in old_value:
            try:
                sid = uuid.UUID(str(old_value["subnet_id"]))
            except (ValueError, TypeError):
                return None
            return await db.get(Subnet, sid)
        return None

    return None


async def _compliance_cursor(db: AsyncSession, rule: AlertRule) -> int:
    """The ``audit_log.seq`` the rule has read up to (#6409).

    ``last_scanned_audit_seq`` counts only while the row it names is still
    there with the time in ``last_scanned_audit_at``: the two are written
    together. Otherwise it is worked out from the time, which is the case for
    a rule last evaluated by an earlier release (no ``seq``, or one that
    release has since left behind) and after ``audit_log`` or ``alert_rule``
    was restored or emptied, where ``seq`` starts over or comes from another
    log.
    """
    cursor = rule.last_scanned_audit_seq
    if cursor == 0:
        return 0
    if cursor is not None:
        stamp = (
            await db.execute(select(AuditLog.timestamp).where(AuditLog.seq == cursor))
        ).scalar()
        if stamp is not None and stamp == rule.last_scanned_audit_at:
            return cursor
    # ``seq + 0`` keeps the planner on the time: for a plain ``min(seq)`` it
    # walks the ``seq`` index from the oldest row until one is late enough.
    first_unread = (
        await db.execute(
            select(func.min(AuditLog.seq + 0)).where(
                AuditLog.timestamp > rule.last_scanned_audit_at
            )
        )
    ).scalar()
    if first_unread is not None:
        return first_unread - 1
    return (await db.execute(select(func.max(AuditLog.seq)))).scalar() or 0


async def _evaluate_compliance_change_rule(
    db: AsyncSession,
    rule: AlertRule,
    now: datetime,
) -> tuple[int, int, int, int, int]:
    """``compliance_change`` — fire one event per audit-log mutation
    against a subnet (or descendant IP / DHCP scope) whose
    classification flag matches ``rule.classification``.

    State model:

    * ``rule.last_scanned_audit_seq`` is the high-water mark: the
      ``audit_log.seq`` read up to. ``seq`` is drawn under the audit
      chain's lock, which a writer holds until it commits, so rows become
      visible in ``seq`` order and none can appear behind the mark. Their
      ``timestamp`` has no such order (#6409).
    * ``rule.last_scanned_audit_at`` is NULL on a fresh rule, meaning
      "never scanned": the first pass marks the newest row as read, so
      historical rows don't retro-fire when an operator first enables the
      rule.
    * Each audit row that matches opens one ``AlertEvent`` keyed by
      the audit row's UUID, so re-running the evaluator is idempotent.
    * Open events auto-resolve after
      ``_COMPLIANCE_CHANGE_AUTO_RESOLVE_HOURS``. Operators can also
      manually mark them resolved on the alerts page.

    Per-pass scan is capped at ``_COMPLIANCE_CHANGE_SCAN_LIMIT`` rows
    so a long-disabled rule flipping on doesn't pause the evaluator.
    """
    targets = await audit_forward._load_targets()  # noqa: SLF001

    opened = 0
    resolved = 0
    delivered_syslog = 0
    delivered_webhook = 0
    delivered_smtp = 0

    classification = rule.classification or ""
    if classification not in COMPLIANCE_CLASSIFICATIONS:
        # #1580 — warn once per rule, not on every 60 s tick. Rules
        # created before the API required a classification (or with
        # an unknown one) are dead until fixed; one warning says so.
        rule_key = str(rule.id)
        if rule_key not in _COMPLIANCE_UNKNOWN_CLASSIFICATION_WARNED:
            _COMPLIANCE_UNKNOWN_CLASSIFICATION_WARNED.add(rule_key)
            logger.warning(
                "alert_compliance_unknown_classification",
                rule=rule_key,
                classification=classification,
            )
        return opened, resolved, delivered_syslog, delivered_webhook, delivered_smtp

    actions = _COMPLIANCE_CHANGE_SCOPE_ACTIONS.get(
        rule.change_scope or "any_change",
        _COMPLIANCE_CHANGE_SCOPE_ACTIONS["any_change"],
    )

    # Auto-resolve old open events for this rule.
    auto_resolve_cutoff = now - timedelta(hours=_COMPLIANCE_CHANGE_AUTO_RESOLVE_HOURS)
    open_res = await db.execute(
        select(AlertEvent).where(
            AlertEvent.rule_id == rule.id,
            AlertEvent.resolved_at.is_(None),
        )
    )
    for ev in open_res.scalars().all():
        # #1578 — conformity events are owned by the conformity
        # engine; this window must not auto-resolve them.
        if ev.subject_type == "conformity":
            continue
        if ev.fired_at < auto_resolve_cutoff:
            ev.resolved_at = now
            resolved += 1

    # Read before the scan and used as its upper bound: everything up to it
    # is committed, so the mark can move there when the scan finds nothing.
    newest = (
        await db.execute(
            select(AuditLog.seq, AuditLog.timestamp).order_by(AuditLog.seq.desc()).limit(1)
        )
    ).first()
    newest_seq, newest_at = (newest.seq, newest.timestamp) if newest else (0, now)

    # First run baselines to the newest row and exits without firing on
    # history.
    if rule.last_scanned_audit_at is None:
        rule.last_scanned_audit_seq = newest_seq
        rule.last_scanned_audit_at = newest_at
        return opened, resolved, delivered_syslog, delivered_webhook, delivered_smtp

    cursor = await _compliance_cursor(db, rule)

    audit_rows = (
        (
            await db.execute(
                select(AuditLog)
                .where(AuditLog.seq > cursor, AuditLog.seq <= newest_seq)
                .where(AuditLog.action.in_(actions))
                .where(AuditLog.resource_type.in_(_COMPLIANCE_RESOURCE_TYPES))
                .where(AuditLog.result == "success")
                .order_by(AuditLog.seq)
                .limit(_COMPLIANCE_CHANGE_SCAN_LIMIT)
            )
        )
        .scalars()
        .all()
    )

    # A full batch stops at its last row; anything less has read everything.
    # The time written is that row's own: ``_compliance_cursor`` checks it,
    # the API shows it, and an earlier release reads on from it.
    if len(audit_rows) == _COMPLIANCE_CHANGE_SCAN_LIMIT:
        rule.last_scanned_audit_seq = audit_rows[-1].seq
        rule.last_scanned_audit_at = audit_rows[-1].timestamp
    else:
        rule.last_scanned_audit_seq = newest_seq
        rule.last_scanned_audit_at = newest_at

    if not audit_rows:
        return opened, resolved, delivered_syslog, delivered_webhook, delivered_smtp

    label = _CLASSIFICATION_LABEL.get(classification, classification)

    # Compliance events use the audit row's UUID as the subject_id, so a row
    # read a second time (the first pass after an upgrade) doesn't fire
    # again, resolved events included.
    existing_event_subjects = set(
        (
            await db.execute(
                select(AlertEvent.subject_id).where(
                    AlertEvent.rule_id == rule.id,
                    AlertEvent.subject_id.in_([str(row.id) for row in audit_rows]),
                )
            )
        )
        .scalars()
        .all()
    )

    for row in audit_rows:
        if str(row.id) in existing_event_subjects:
            continue

        subnet = await _resolve_compliance_subnet(
            db,
            resource_type=row.resource_type,
            resource_id=row.resource_id,
            old_value=row.old_value if isinstance(row.old_value, dict) else None,
        )
        if subnet is None:
            continue
        if not getattr(subnet, classification, False):
            continue

        actor = row.user_display_name or "<system>"
        changed = (
            ", ".join(row.changed_fields)
            if isinstance(row.changed_fields, list) and row.changed_fields
            else ""
        )
        descriptor = f"{row.action}"
        if changed:
            descriptor = f"{row.action} ({changed})"

        display = f"{row.resource_type} {row.resource_display}"[:500]
        subnet_label = f"{subnet.network}"
        if subnet.name:
            subnet_label += f" ({subnet.name})"
        message = (
            f"{label}-scoped {row.resource_type} {row.resource_display} "
            f"in subnet {subnet_label} — {descriptor} by {actor}"
        )

        event = AlertEvent(
            rule_id=rule.id,
            subject_type=f"audit:{row.resource_type}",
            subject_id=str(row.id),
            subject_display=display,
            severity=rule.severity,
            message=message,
            fired_at=now,
            last_observed_value={
                "audit_id": str(row.id),
                "audit_timestamp": row.timestamp.isoformat(),
                "subnet_id": str(subnet.id),
                "classification": classification,
                "action": row.action,
                "actor": actor,
                "changed_fields": (
                    row.changed_fields if isinstance(row.changed_fields, list) else None
                ),
            },
        )
        db.add(event)
        await db.flush()
        ds, dw, dm = await _deliver_or_defer(rule, event, targets)
        event.delivered_syslog = ds
        event.delivered_webhook = dw
        event.delivered_smtp = dm
        opened += 1
        if ds:
            delivered_syslog += 1
        if dw:
            delivered_webhook += 1
        if dm:
            delivered_smtp += 1

    return opened, resolved, delivered_syslog, delivered_webhook, delivered_smtp


# Built-in compliance_change rules seeded on first start. Disabled by
# default — the operator opts in by flipping ``enabled`` on the row
# after wiring the audit-forward targets they want the alerts to fan
# out to. We deliberately avoid auto-creating these only when at
# least one classification flag is set, because that would create a
# chicken-and-egg problem where flipping the first PCI flag wouldn't
# also fire the rule on its own create event.
_COMPLIANCE_RULE_SEEDS: list[dict[str, Any]] = [
    {
        "name": "PCI scope changes",
        "description": (
            "Fires whenever a PCI-scoped subnet (or an IP / DHCP scope inside "
            "one) is created, updated, or deleted. Toggle on after configuring "
            "an audit-forward target to receive the events."
        ),
        "rule_type": RULE_TYPE_COMPLIANCE_CHANGE,
        "classification": "pci_scope",
        "change_scope": "any_change",
        "severity": "warning",
    },
    {
        "name": "HIPAA scope changes",
        "description": (
            "Fires whenever a HIPAA-scoped subnet (or an IP / DHCP scope inside "
            "one) is created, updated, or deleted."
        ),
        "rule_type": RULE_TYPE_COMPLIANCE_CHANGE,
        "classification": "hipaa_scope",
        "change_scope": "any_change",
        "severity": "warning",
    },
    {
        "name": "Internet-facing scope changes",
        "description": (
            "Fires whenever an internet-facing subnet (or an IP / DHCP scope "
            "inside one) is created, updated, or deleted."
        ),
        "rule_type": RULE_TYPE_COMPLIANCE_CHANGE,
        "classification": "internet_facing",
        "change_scope": "any_change",
        "severity": "warning",
    },
]


_AUDIT_CHAIN_RULE_NAME = "audit-chain-broken"


async def seed_audit_chain_alert_rule() -> None:
    """Seed the singleton ``audit-chain-broken`` rule (issue #73).

    Enabled by default — tampering is one of the few signals every
    deployment wants to know about; opt-out is for the rare operator
    who genuinely doesn't want it. Keyed on ``name`` since there's
    only one rule per platform.
    """
    from app.db import AsyncSessionLocal  # noqa: PLC0415
    from app.models.alerts import AlertRule  # noqa: PLC0415

    async with AsyncSessionLocal() as session:
        existing = await session.scalar(
            select(AlertRule).where(AlertRule.name == _AUDIT_CHAIN_RULE_NAME)
        )
        if existing is not None:
            return
        session.add(
            AlertRule(
                name=_AUDIT_CHAIN_RULE_NAME,
                description=(
                    "Fires when the nightly audit-log chain verifier finds a "
                    "row whose hash doesn't match its predecessor — strong "
                    "evidence of tampering with the audit trail. Critical "
                    "severity by default; auto-resolves on the next pass "
                    "that finds the chain back in sync."
                ),
                rule_type=RULE_TYPE_AUDIT_CHAIN_BROKEN,
                severity="critical",
                enabled=True,
                notify_syslog=True,
                notify_webhook=True,
                notify_smtp=True,
            )
        )
        await session.commit()


_SCHEMA_BEHIND_HEAD_RULE_NAME = "schema-behind-head"


async def seed_schema_behind_head_alert_rule() -> None:
    """Seed the singleton ``schema-behind-head`` rule (issue #565).

    Enabled by default — a worker running against a DB behind the
    bundled migrations is a real "code deployed before migrate ran"
    footgun that every deployment wants surfaced loudly instead of a
    silent background retry loop. Keyed on ``name`` (one rule per
    platform); an operator who disables / renames it is never
    overridden by a later boot.
    """
    from app.db import AsyncSessionLocal  # noqa: PLC0415
    from app.models.alerts import AlertRule  # noqa: PLC0415

    async with AsyncSessionLocal() as session:
        existing = await session.scalar(
            select(AlertRule).where(AlertRule.name == _SCHEMA_BEHIND_HEAD_RULE_NAME)
        )
        if existing is not None:
            return
        session.add(
            AlertRule(
                name=_SCHEMA_BEHIND_HEAD_RULE_NAME,
                description=(
                    "Fires when the Celery worker/beat finds the database schema "
                    "behind the Alembic head bundled in the running image — i.e. "
                    "the app was deployed before 'alembic upgrade head' ran, so "
                    "background tasks fail against missing tables/columns. "
                    "Auto-resolves on the next check that finds the schema back "
                    "at head. Set STRICT_SCHEMA_CHECK=true to also refuse to "
                    "process tasks while behind."
                ),
                rule_type=RULE_TYPE_SCHEMA_BEHIND_HEAD,
                severity="critical",
                enabled=True,
                notify_syslog=True,
                notify_webhook=True,
                notify_smtp=True,
            )
        )
        await session.commit()


_ACME_MANUAL_RENEWAL_RULE_NAME = "acme-manual-renewal"


async def seed_acme_manual_renewal_alert_rule() -> None:
    """Seed the singleton ``acme-manual-renewal`` rule (#1529).

    Enabled by default — a Let's Encrypt cert that auto-renewal must
    skip because its issuance shape needs a person (manual DNS-01)
    should page loudly instead of silently expiring while the sweep
    mints orders that can never succeed. Keyed on ``name``; an operator
    who disables / renames it is never overridden by a later boot.
    """
    from app.db import AsyncSessionLocal  # noqa: PLC0415
    from app.models.alerts import AlertRule  # noqa: PLC0415

    async with AsyncSessionLocal() as session:
        existing = await session.scalar(
            select(AlertRule).where(AlertRule.name == _ACME_MANUAL_RENEWAL_RULE_NAME)
        )
        if existing is not None:
            return
        session.add(
            AlertRule(
                name=_ACME_MANUAL_RENEWAL_RULE_NAME,
                description=(
                    "Fires when the ACME auto-renewal sweep finds an active "
                    "Let's Encrypt certificate inside its renewal window whose "
                    "issuance shape cannot be renewed unattended (manual "
                    "DNS-01 for domains SpatiumDDI does not host). The sweep "
                    "skips the cert instead of creating an order that can "
                    "never succeed; renew it by hand via a fresh ACME issue. "
                    "Auto-resolves when the sweep next renews the cert."
                ),
                rule_type=RULE_TYPE_ACME_MANUAL_RENEWAL,
                severity="warning",
                enabled=True,
                notify_syslog=True,
                notify_webhook=True,
                notify_smtp=True,
            )
        )
        await session.commit()


async def seed_firewall_apply_stalled_alert_rule() -> None:
    """Seed the singleton ``firewall.apply_stalled`` rule (issue #285 Phase 2d).

    DISABLED by default — it's only meaningful once an operator has enabled
    server-side firewall render (``firewall_enabled``); seeding it on signals
    its existence in the Alerts UI without firing on installs that never opt
    in. Keyed on ``name`` (one rule per platform); an operator who enables /
    renames it is never overridden.
    """
    from app.db import AsyncSessionLocal  # noqa: PLC0415
    from app.models.alerts import AlertRule  # noqa: PLC0415

    async with AsyncSessionLocal() as session:
        existing = await session.scalar(
            select(AlertRule).where(AlertRule.name == _FIREWALL_APPLY_STALLED_RULE_NAME)
        )
        if existing is not None:
            return
        session.add(
            AlertRule(
                name=_FIREWALL_APPLY_STALLED_RULE_NAME,
                description=(
                    "Fires when an appliance's control-plane-rendered firewall "
                    "ruleset hasn't been applied by the host runner past a short "
                    "grace window, while the node's last apply was a clean 'ok' "
                    "(i.e. a genuine stall, not an apply error or a deliberate "
                    "auto-revert). Distinct from agent-offline — the message says "
                    "whether the supervisor itself is stale or just the host "
                    "firewall runner. Auto-resolves once the node applies the "
                    "rendered ruleset. Enable once server-side firewall render is on."
                ),
                rule_type=RULE_TYPE_FIREWALL_APPLY_STALLED,
                severity="warning",
                enabled=False,
                notify_syslog=True,
                notify_webhook=True,
                notify_smtp=False,
            )
        )
        await session.commit()


_AGENT_CONFIG_REJECTED_RULE_NAME = "Agent config apply rejected"
_AGENT_SPOOL_TRIMMED_RULE_NAME = "Agent push spool trimmed"
_AGENT_DAEMON_DEGRADED_RULE_NAME = "Agent daemon not serving"


async def seed_node_pressure_alert_rule() -> None:
    """Seed the #983 Phase 2 PSI rule, ENABLED by default.

    Safe to enable everywhere despite being new and uncalibrated, because it
    cannot fire where the reading does not exist: a kubelet below 1.36
    reports no PSI at all, and the matcher treats that as "no match" rather
    than as zero. So on upgrade day it is silent until the node is actually
    running 1.36, and silent after that until something stalls.

    The default threshold is deliberately conservative. #983 asked for
    "warning at sustained cpu.some / memory.some" without a number, and the
    honest position is that nobody has watched PSI on a loaded appliance yet
    — so it is set where the reading is unambiguous rather than where it is
    sensitive. 50% means half of every five-minute window had something
    blocked; a node doing that is not merely busy. Tune it DOWN once there
    are field numbers to tune against; starting low would page on day one
    and teach operators to ignore it, which costs more than a late alarm.

    Keyed on ``name``; an operator who disables or renames it is never
    overridden.
    """
    from app.db import AsyncSessionLocal  # noqa: PLC0415
    from app.models.alerts import AlertRule  # noqa: PLC0415

    async with AsyncSessionLocal() as session:
        existing = await session.scalar(
            select(AlertRule).where(AlertRule.name == _NODE_PRESSURE_RULE_NAME)
        )
        if existing is not None:
            return
        session.add(
            AlertRule(
                name=_NODE_PRESSURE_RULE_NAME,
                description=(
                    "Fires when a cluster node reports sustained resource stalling "
                    "through PSI (Pressure Stall Information, Kubernetes 1.36+). "
                    "Utilisation cannot see this: a node at 70% CPU with a run "
                    "queue behind one core and a node at 70% without one look "
                    "identical, and only the first one drops traffic. Warning when "
                    "CPU or memory 'some' stalling holds above the threshold across "
                    "a 5-minute window; critical when memory 'full' stalling — every "
                    "runnable task blocked — holds above 1% of that window. Silent "
                    "on nodes whose kubelet does not report PSI. Auto-resolves when "
                    "the pressure clears."
                ),
                rule_type=RULE_TYPE_NODE_PRESSURE,
                severity="warning",
                enabled=True,
                threshold_percent=50,
            )
        )
        await session.commit()


async def seed_cluster_dns_alert_rule() -> None:
    """Seed the #985 rule, ENABLED by default.

    Safe on by default for the same reason as ``agent_config_rejected``: it
    needs no configuration, reads a signal that is either present or
    explicitly unknown, and the failure it catches is invisible on every
    other panel. It is also inert off the appliance — the matcher returns
    immediately when ``appliance_mode`` is off, and an unknown reading raises
    rather than fires.

    Severity is decided by the matcher per finding, not by the rule: a thin
    or co-located deployment is a warning (DNS answers, it just will not
    survive a node loss), while nothing ready or a failed resolve probe is
    critical. So the rule's own severity is only the floor.

    Keyed on ``name``; an operator who disables or renames it is never
    overridden.
    """
    from app.db import AsyncSessionLocal  # noqa: PLC0415
    from app.models.alerts import AlertRule  # noqa: PLC0415

    async with AsyncSessionLocal() as session:
        existing = await session.scalar(
            select(AlertRule).where(AlertRule.name == _CLUSTER_DNS_RULE_NAME)
        )
        if existing is not None:
            return
        session.add(
            AlertRule(
                name=_CLUSTER_DNS_RULE_NAME,
                description=(
                    "Fires when the k3s cluster's DNS (CoreDNS) is down, thinner "
                    "than the appliance targets, co-located on one node, or not "
                    "answering a test lookup. Every pod resolves "
                    "*.svc.cluster.local through it — the api reaches Postgres and "
                    "Redis that way — so a failure here surfaces later as unrelated "
                    "components failing to start. Warning when replicas are missing "
                    "or share a node; critical when none are ready or the resolve "
                    "probe fails. Silent where cluster DNS state cannot be read. "
                    "Auto-resolves when cluster DNS recovers."
                ),
                rule_type=RULE_TYPE_CLUSTER_DNS_DEGRADED,
                severity="warning",
                enabled=True,
            )
        )
        await session.commit()


async def seed_appliance_storage_alert_rule() -> None:
    """Seed the #999 Part A rule, ENABLED by default.

    Safe on everywhere for the same reason as ``cluster_dns_degraded``:
    it needs no configuration and cannot fire where the reading does not
    exist. A supervisor too old to collect storage state ships no
    ``storage`` key and is skipped; an ordinary single-disk appliance
    reports an empty snapshot and is skipped. So enabling it on upgrade
    day is silent until somebody actually builds an array — which is the
    point, because the day they do is the day the silence starts costing
    them.

    Severity is decided by the matcher per finding, not by the rule, so
    the rule's own severity is only the floor. Keyed on ``name``; an
    operator who disables or renames it is never overridden.
    """
    from app.db import AsyncSessionLocal  # noqa: PLC0415
    from app.models.alerts import AlertRule  # noqa: PLC0415

    async with AsyncSessionLocal() as session:
        existing = await session.scalar(
            select(AlertRule).where(AlertRule.name == _APPLIANCE_STORAGE_RULE_NAME)
        )
        if existing is not None:
            return
        session.add(
            AlertRule(
                name=_APPLIANCE_STORAGE_RULE_NAME,
                description=(
                    "Fires when an appliance's software RAID array or multipath "
                    "map loses redundancy. A mirror nobody watches silently "
                    "becomes a single disk: the array drops a member, the box "
                    "keeps serving perfectly, and the operator finds out when "
                    "the survivor dies. Critical when an array is running on the "
                    "last members it needs or a LUN is down to one path; warning "
                    "when redundancy is reduced but a further failure is still "
                    "survivable, or when an assembled array will not report its "
                    "member count. A routine scrub or resync on an intact array "
                    "is shown on the dashboards with its progress and is "
                    "deliberately NOT an event — a monthly checkarray cron would "
                    "otherwise notify every operator with an array, every month, "
                    "about their array working correctly. Silent on appliances "
                    "with no arrays and on supervisors too old to report storage "
                    "state. Auto-resolves when redundancy is restored."
                ),
                rule_type=RULE_TYPE_APPLIANCE_STORAGE_DEGRADED,
                severity="warning",
                enabled=True,
            )
        )
        await session.commit()


async def seed_appliance_disk_health_alert_rules() -> None:
    """Seed the two #4731 rules, DISABLED.

    Keyed on ``name``: an operator who enables, retunes, renames or deletes
    one is never overridden (a deleted one is re-created disabled at next
    start, like the other startup-seeded infrastructure rules).
    """
    from app.db import AsyncSessionLocal  # noqa: PLC0415
    from app.models.alerts import AlertRule  # noqa: PLC0415

    specs = (
        (
            _APPLIANCE_DISK_SMART_RULE_NAME,
            RULE_TYPE_APPLIANCE_DISK_SMART_FAILING,
            None,
            "Fires when an appliance's disk reports SMART overall-health FAILED "
            "(critical), has sectors waiting to be remapped or already remapped, "
            "logs media errors, or has run out of spare capacity. Silent on disks "
            "that hide SMART (virtual disks, RAID volumes) and on supervisors too "
            "old to report. Auto-resolves when the condition clears; a collector "
            "that stops reporting holds an open alert rather than resolving it.",
        ),
        (
            _APPLIANCE_DISK_WEAR_RULE_NAME,
            RULE_TYPE_APPLIANCE_DISK_WEAR_HIGH,
            DEFAULT_DISK_WEAR_THRESHOLD,
            "Fires when an SSD / NVMe disk has used at least the threshold "
            f"percentage of its rated endurance ({DEFAULT_DISK_WEAR_THRESHOLD}% by "
            "default; critical at 100%). The planned-replacement warning for a "
            "single-disk node with no RAID to absorb the failure.",
        ),
    )
    async with AsyncSessionLocal() as session:
        for name, rule_type, threshold, description in specs:
            if await session.scalar(select(AlertRule).where(AlertRule.name == name)) is not None:
                continue
            session.add(
                AlertRule(
                    name=name,
                    description=description,
                    rule_type=rule_type,
                    severity="warning",
                    enabled=False,
                    threshold_percent=threshold,
                )
            )
        await session.commit()


async def seed_postgres_instance_alert_rule() -> None:
    """Seed the #2856 rule, ENABLED by default.

    Safe on everywhere: it needs no configuration, is inert off the
    appliance and on any Postgres that is not a CNPG cluster, and a healthy
    cluster has no findings. Severity is decided by the matcher from how
    long the finding has held, so the rule's own severity is only the floor.
    Keyed on ``name``; an operator who disables or renames it is never
    overridden.
    """
    from app.db import AsyncSessionLocal  # noqa: PLC0415
    from app.models.alerts import AlertRule  # noqa: PLC0415

    async with AsyncSessionLocal() as session:
        existing = await session.scalar(
            select(AlertRule).where(AlertRule.name == _POSTGRES_INSTANCE_RULE_NAME)
        )
        if existing is not None:
            return
        session.add(
            AlertRule(
                name=_POSTGRES_INSTANCE_RULE_NAME,
                description=(
                    "Fires when an instance of the appliance's PostgreSQL cluster "
                    "has not been Ready, or a standby has not been streaming WAL "
                    "from the primary, for 5 minutes; critical after 15. At once "
                    "for a copy that was set aside because its node has another "
                    "one. CNPG "
                    "counts a standby that is up but not replicating as healthy, "
                    "so this reads the primary's own list of standbys "
                    "(pg_stat_replication). Names the instance and its node. "
                    "Silent off the appliance. Auto-resolves when the instance "
                    "recovers."
                ),
                rule_type=RULE_TYPE_POSTGRES_INSTANCE_UNHEALTHY,
                severity="warning",
                enabled=True,
            )
        )
        await session.commit()


def _appliance_disk_description(*, legacy: bool = False) -> str:
    """The seeded /var rule's description; ``legacy`` is the pre-#3232 text."""
    tail = "threshold." if legacy else f"{int(_PCT_RESOLVE_MARGIN)} points below the threshold."
    return (
        "Fires when an appliance's /var data partition (Postgres, "
        "container images, logs) fills. Warning at the threshold "
        f"({_APPLIANCE_DISK_USAGE_DEFAULT_PCT}% by default); critical at "
        f"{_APPLIANCE_DISK_CRITICAL_PCT}% used whatever the threshold, a "
        "few points before the kubelet's eviction line: from about 90% "
        "used the kubelet is down to its last 5% of free space (ext4 "
        "keeps another 5% for root) and evicts pods, the control "
        "plane's among them. Silent on supervisors that do not report "
        "/var; a reading that stops arriving holds an open alert rather "
        "than resolving it. Auto-resolves "
        + ("when usage drops below the " if legacy else "once usage is ")
        + tail
    )


async def seed_appliance_disk_usage_alert_rule() -> None:
    """Seed the #2240 rule, ENABLED by default, warning at 80%.

    Safe on everywhere: it needs no configuration, cannot fire where the
    reading does not exist (a supervisor that reports no ``/var`` is
    skipped), and is silent on every node below 80%. Severity is decided by
    the matcher per node, so the rule's own severity is only the floor.

    Keyed on ``name``, like the other startup-seeded infrastructure rules: an
    operator who disables or retunes it is never overridden.
    """
    from app.db import AsyncSessionLocal  # noqa: PLC0415
    from app.models.alerts import AlertRule  # noqa: PLC0415

    async with AsyncSessionLocal() as session:
        existing = await session.scalar(
            select(AlertRule).where(AlertRule.name == _APPLIANCE_DISK_RULE_NAME)
        )
        if existing is not None:
            # #3232 — the seeded text used to promise a resolve at the
            # threshold; refresh it only while the operator has not edited it.
            if existing.description == _appliance_disk_description(legacy=True):
                existing.description = _appliance_disk_description()
                await session.commit()
            return
        session.add(
            AlertRule(
                name=_APPLIANCE_DISK_RULE_NAME,
                description=_appliance_disk_description(),
                rule_type=RULE_TYPE_APPLIANCE_DISK_USAGE,
                severity="warning",
                enabled=True,
                threshold_percent=_APPLIANCE_DISK_USAGE_DEFAULT_PCT,
            )
        )
        await session.commit()


async def seed_appliance_heartbeat_alert_rule() -> None:
    """Seed the #2259 rule, ENABLED by default.

    Needs no configuration and cannot false-fire on an install with no
    appliances (Compose / plain k8s have none). Keyed on ``name``; an
    operator who disables or renames it is never overridden.
    """
    from app.db import AsyncSessionLocal  # noqa: PLC0415
    from app.models.alerts import AlertRule  # noqa: PLC0415

    async with AsyncSessionLocal() as session:
        existing = await session.scalar(
            select(AlertRule).where(AlertRule.name == _APPLIANCE_HEARTBEAT_RULE_NAME)
        )
        if existing is not None:
            return
        session.add(
            AlertRule(
                name=_APPLIANCE_HEARTBEAT_RULE_NAME,
                description=(
                    "Fires when an approved appliance's supervisor has not "
                    "heartbeated for 5 minutes (critical after 30). Fleet shows "
                    "each node's LAST reported role and service health, so a "
                    "node whose supervisor died keeps looking healthy; this is "
                    "the alarm for the silence itself, and covers control-plane "
                    "and observer-only nodes that no DNS/DHCP reachability rule "
                    "watches. Auto-resolves when heartbeats resume."
                ),
                rule_type=RULE_TYPE_APPLIANCE_HEARTBEAT_STALE,
                severity="warning",
                enabled=True,
            )
        )
        await session.commit()


async def seed_agent_config_rejected_alert_rule() -> None:
    """Seed the #882 rule, ENABLED by default.

    Unlike the firewall-stalled and DNS-anomaly rules — which are seeded off
    because they only make sense once an optional subsystem is switched on —
    this one applies to every install that runs an agent, needs no
    configuration, and cannot false-fire: it reads a verdict the agent itself
    reported about its own apply. The failure it catches (a saved config that
    silently never went live) is invisible on every other signal, so leaving
    the alarm off by default would mean the operator has to already suspect
    the problem in order to find out about it.

    Keyed on ``name``; an operator who disables or renames it is never
    overridden.
    """
    from app.db import AsyncSessionLocal  # noqa: PLC0415
    from app.models.alerts import AlertRule  # noqa: PLC0415

    async with AsyncSessionLocal() as session:
        existing = await session.scalar(
            select(AlertRule).where(AlertRule.name == _AGENT_CONFIG_REJECTED_RULE_NAME)
        )
        if existing is not None:
            return
        session.add(
            AlertRule(
                name=_AGENT_CONFIG_REJECTED_RULE_NAME,
                description=(
                    "Fires when a DNS, DHCP or Looking Glass agent reports that it "
                    "could not apply the configuration the control plane sent it. "
                    "The agent reverts to its last-known-good config and keeps "
                    "serving, so the server stays reachable and healthy while NOT "
                    "running what is saved here — a divergence no reachability or "
                    "health check can see. Severity follows the agent's verdict: a "
                    "rollback is a warning; a failed rollback, or a failure with no "
                    "previous config to fall back to, is critical. Auto-resolves "
                    "when the agent reports a successful apply."
                ),
                rule_type=RULE_TYPE_AGENT_CONFIG_REJECTED,
                severity="warning",
                enabled=True,
                notify_syslog=True,
                notify_webhook=True,
                notify_smtp=False,
            )
        )
        await session.commit()


async def seed_agent_spool_trimmed_alert_rule() -> None:
    """Seed the #1077 rule, ENABLED by default.

    Silent on every install whose agents never hit their spool cap — which is
    every install whose control-plane outages are shorter than a few hundred
    MiB of backlog — and on agents too old to report a spool. When it does
    speak, data the operator would otherwise assume was replayed is gone, and
    nothing else says so: the charts just have a hole. Keyed on ``name``; an
    operator who disables or renames it is never overridden.
    """
    from app.db import AsyncSessionLocal  # noqa: PLC0415
    from app.models.alerts import AlertRule  # noqa: PLC0415

    async with AsyncSessionLocal() as session:
        existing = await session.scalar(
            select(AlertRule).where(AlertRule.name == _AGENT_SPOOL_TRIMMED_RULE_NAME)
        )
        if existing is not None:
            return
        session.add(
            AlertRule(
                name=_AGENT_SPOOL_TRIMMED_RULE_NAME,
                description=(
                    "Fires when a DNS or DHCP agent's durable push spool reached "
                    "its size cap during a control-plane outage and discarded its "
                    "oldest queued batches, so part of the outage's logs, metrics "
                    "or lease events will never arrive. Critical when Kea lease "
                    "events were trimmed (leases missing from IPAM and DDNS until "
                    "renewal), otherwise a warning. Auto-resolves 24 h after the "
                    "last trim."
                ),
                rule_type=RULE_TYPE_AGENT_SPOOL_TRIMMED,
                severity="warning",
                enabled=True,
                notify_syslog=True,
                notify_webhook=True,
                notify_smtp=False,
            )
        )
        await session.commit()


_DNS_MEMORY_PRESSURE_RULE_NAME = "DNS group near its memory limit"


async def seed_dns_memory_pressure_alert_rule() -> None:
    """Seed the #3551 rule, ENABLED by default.

    Silent on every group whose zones and blocklists fit comfortably in its
    agents' memory limit. It speaks when a supported change (a second view, a
    larger list) would put named over the limit, where the next symptom is
    every agent of the group OOM-killed in a loop. Keyed on ``name``; an
    operator who disables or renames it is never overridden.
    """
    from app.db import AsyncSessionLocal  # noqa: PLC0415
    from app.models.alerts import AlertRule  # noqa: PLC0415

    async with AsyncSessionLocal() as session:
        existing = await session.scalar(
            select(AlertRule).where(AlertRule.name == _DNS_MEMORY_PRESSURE_RULE_NAME)
        )
        if existing is not None:
            return
        session.add(
            AlertRule(
                name=_DNS_MEMORY_PRESSURE_RULE_NAME,
                description=(
                    "Fires when a BIND9 server group's estimated named memory "
                    "reaches 80% of the memory limit its agents report (or the "
                    "2 GiB default when none has). Each DNS view that applies a "
                    "blocklist loads its own copy of it, so adding a view can "
                    "OOM-kill every agent in the group. Critical at 100%."
                ),
                rule_type=RULE_TYPE_DNS_MEMORY_PRESSURE,
                severity="warning",
                enabled=True,
                notify_syslog=True,
                notify_webhook=True,
                notify_smtp=False,
            )
        )
        await session.commit()


_DNSSEC_MULTI_SIGNER_RULE_NAME = "DNSSEC zone signed by several servers"


async def seed_dnssec_multi_signer_alert_rule() -> None:
    """Seed the #1762 rule, ENABLED by default.

    Silent on every install whose signed zones each sit on a single-server
    group, which every operator path now enforces. It speaks only for a state
    the control plane could not refuse (a zone signed before the rule, or an
    agent that auto-registered into a signed group), and that state is a
    validation outage nothing else reports: every server answers and every
    health check is green. Keyed on ``name``; an operator who disables or
    renames it is never overridden.
    """
    from app.db import AsyncSessionLocal  # noqa: PLC0415
    from app.models.alerts import AlertRule  # noqa: PLC0415

    async with AsyncSessionLocal() as session:
        existing = await session.scalar(
            select(AlertRule).where(AlertRule.name == _DNSSEC_MULTI_SIGNER_RULE_NAME)
        )
        if existing is not None:
            return
        session.add(
            AlertRule(
                name=_DNSSEC_MULTI_SIGNER_RULE_NAME,
                description=(
                    "Fires for every DNSSEC-signed zone whose server group has more "
                    "than one DNS server. Each server signs with its own keys, so the "
                    "DS published at the parent matches at most one of them and "
                    "validating resolvers get SERVFAIL from the others. Auto-resolves "
                    "when the zone is unsigned or the group is back to one server."
                ),
                rule_type=RULE_TYPE_DNSSEC_MULTI_SIGNER,
                severity="critical",
                enabled=True,
                notify_syslog=True,
                notify_webhook=True,
                notify_smtp=False,
            )
        )
        await session.commit()


_DHCP_SCOPE_UNCOORDINATED_RULE_NAME = "DHCP scope served uncoordinated"


async def seed_dhcp_scope_uncoordinated_alert_rule() -> None:
    """Seed the #1110 rule, ENABLED by default.

    Silent on every install with one server per group and on a working pair; it
    only speaks when two servers already hand out, or can hand out, the same
    addresses. That is the outage, not an early warning,
    and nothing else says it: both servers report the scope healthy. Keyed on
    ``name``; an operator who disables or renames it is never overridden.
    """
    from app.db import AsyncSessionLocal  # noqa: PLC0415
    from app.models.alerts import AlertRule  # noqa: PLC0415

    async with AsyncSessionLocal() as session:
        existing = await session.scalar(
            select(AlertRule).where(AlertRule.name == _DHCP_SCOPE_UNCOORDINATED_RULE_NAME)
        )
        if existing is not None:
            return
        session.add(
            AlertRule(
                name=_DHCP_SCOPE_UNCOORDINATED_RULE_NAME,
                description=(
                    "Fires for each DHCP scope that two or more servers serve without "
                    "coordinating: Windows DHCP servers holding it with no failover "
                    "relationship covering it, over overlapping ranges, or a Windows "
                    "server holding a scope a Kea server in the same group also serves; "
                    "or two Kea servers of one group with no working failover. "
                    "Each server can hand the same address to a different client, while "
                    "both report the scope healthy. Resolves when the scope is put in a "
                    "failover relationship that works or left on one server only."
                ),
                rule_type=RULE_TYPE_DHCP_SCOPE_UNCOORDINATED,
                severity="critical",
                enabled=True,
                notify_syslog=True,
                notify_webhook=True,
                notify_smtp=False,
            )
        )
        await session.commit()


_DHCP_RELAY_VIP_DIRECT_SOCKET_RULE_NAME = "DHCP group in direct mode behind the relay VIP"


async def seed_dhcp_relay_vip_direct_socket_alert_rule() -> None:
    """Seed the #2899 rule, ENABLED by default.

    Silent unless a MetalLB DHCP relay VIP is set AND a group it fronts reads
    raw sockets — a state in which about one relay in N already gets no
    answer, and no counter or other alarm says so. Keyed on ``name``; an
    operator who disables or renames it is never overridden.
    """
    from app.db import AsyncSessionLocal  # noqa: PLC0415
    from app.models.alerts import AlertRule  # noqa: PLC0415

    async with AsyncSessionLocal() as session:
        existing = await session.scalar(
            select(AlertRule).where(AlertRule.name == _DHCP_RELAY_VIP_DIRECT_SOCKET_RULE_NAME)
        )
        if existing is not None:
            return
        session.add(
            AlertRule(
                name=_DHCP_RELAY_VIP_DIRECT_SOCKET_RULE_NAME,
                description=(
                    "Fires for each DHCP server group served through the MetalLB DHCP "
                    "relay VIP while its client reachability is direct (Kea raw "
                    "sockets). Relays whose flows land on the node announcing the VIP "
                    "get no answer, about one relay in N for N nodes, and no packet "
                    "counter shows it. Resolves when the group is set to relay, or the "
                    "relay VIP is cleared."
                ),
                rule_type=RULE_TYPE_DHCP_RELAY_VIP_DIRECT_SOCKET,
                severity="critical",
                enabled=True,
                notify_syslog=True,
                notify_webhook=True,
                notify_smtp=False,
            )
        )
        await session.commit()


_DNS_BLOCKLIST_FEED_STALE_RULE_NAME = "DNS blocklist feed stale"


async def seed_dns_blocklist_feed_stale_alert_rule() -> None:
    """Seed the #2313 rule, ENABLED by default.

    Silent on an install with no feed-sourced blocklist. A feed that stops
    refreshing keeps enforcing its last entries, so nothing visibly breaks and
    nothing else says it has gone stale. The 3-interval threshold is fixed
    (the issue's "~3x"), so the rule has no parameters. Keyed on ``name``; an
    operator who disables or renames it is never overridden.
    """
    from app.db import AsyncSessionLocal  # noqa: PLC0415
    from app.models.alerts import AlertRule  # noqa: PLC0415

    async with AsyncSessionLocal() as session:
        existing = await session.scalar(
            select(AlertRule).where(AlertRule.name == _DNS_BLOCKLIST_FEED_STALE_RULE_NAME)
        )
        if existing is not None:
            return
        session.add(
            AlertRule(
                name=_DNS_BLOCKLIST_FEED_STALE_RULE_NAME,
                description=(
                    "Fires for each enabled blocklist feed whose refresh has not "
                    "succeeded within three of its own update intervals (a feed that "
                    "never succeeded is measured from its creation). A server that renders "
                    "the list keeps enforcing the entries it last had. Lists set to manual "
                    "refresh are ignored. Resolves on the next successful refresh."
                ),
                rule_type=RULE_TYPE_DNS_BLOCKLIST_FEED_STALE,
                severity="warning",
                enabled=True,
                notify_syslog=True,
                notify_webhook=True,
                notify_smtp=False,
            )
        )
        await session.commit()


_DNS_POOL_HEALTH_STALE_RULE_NAME = "DNS pool health checks stale"


async def seed_dns_pool_health_stale_alert_rule() -> None:
    """Seed the #2312 rule, ENABLED by default.

    Silent on an install with no DNS pool. Pools fail open, so when the
    health-check dispatcher stops, a member that died afterwards keeps being
    answered and every surface still reads "healthy". The 3-interval threshold
    is fixed, so the rule has no parameters. Keyed on ``name``; an operator who
    disables or renames it is never overridden.
    """
    from app.db import AsyncSessionLocal  # noqa: PLC0415
    from app.models.alerts import AlertRule  # noqa: PLC0415

    async with AsyncSessionLocal() as session:
        existing = await session.scalar(
            select(AlertRule).where(AlertRule.name == _DNS_POOL_HEALTH_STALE_RULE_NAME)
        )
        if existing is not None:
            return
        session.add(
            AlertRule(
                name=_DNS_POOL_HEALTH_STALE_RULE_NAME,
                description=(
                    "Fires for each enabled DNS pool whose members' health verdicts have "
                    "not been refreshed within three of the pool's check intervals. The "
                    "pool keeps serving the members it last judged healthy, so a member "
                    "that has since died stays in the answer set. Resolves when the "
                    "health-check task checks the pool again."
                ),
                rule_type=RULE_TYPE_DNS_POOL_HEALTH_STALE,
                severity="warning",
                enabled=True,
                notify_syslog=True,
                notify_webhook=True,
                notify_smtp=False,
            )
        )
        await session.commit()


_DNS_TRANSFER_RULES: tuple[tuple[str, str, str, str], ...] = (
    (
        RULE_TYPE_DNS_TRANSFER_REFUSED,
        "DNS zone transfer refused",
        "warning",
        "Fires for each zone and client address whose zone-transfer requests "
        "were refused several times within an hour, from the primary's own "
        "log: a secondary missing from the allow-transfer list, or something "
        "probing for a zone. Resolves when the hour passes quiet.",
    ),
    (
        RULE_TYPE_DNS_TRANSFER_UNEXPECTED_CLIENT,
        "DNS zone transferred to an unexpected client",
        "warning",
        "Fires for each zone and client address that completed a transfer in "
        "the last day without being one of the group's servers or a listed "
        "secondary (allow-transfer / also-notify) or signing with a key "
        "SpatiumDDI generated for the group.",
    ),
)


async def seed_dns_transfer_alert_rules() -> None:
    """Seed the #4495 rules, DISABLED by default.

    Collection of the transfer events does not depend on them; the operator
    opts in once they know which peers are theirs. Keyed on ``name``; one the
    operator renamed or enabled is never overridden.
    """
    from app.db import AsyncSessionLocal  # noqa: PLC0415
    from app.models.alerts import AlertRule  # noqa: PLC0415

    async with AsyncSessionLocal() as session:
        for rule_type, name, severity, description in _DNS_TRANSFER_RULES:
            existing = await session.scalar(select(AlertRule).where(AlertRule.name == name))
            if existing is not None:
                continue
            session.add(
                AlertRule(
                    name=name,
                    description=description,
                    rule_type=rule_type,
                    severity=severity,
                    enabled=False,
                    notify_syslog=True,
                    notify_webhook=True,
                    notify_smtp=False,
                )
            )
        await session.commit()


_DNS_SECONDARY_RULES: tuple[tuple[str, str, str, str], ...] = (
    (
        RULE_TYPE_DNS_SECONDARY_TRANSFER_FAILED,
        "DNS secondary zone transfer failing",
        "warning",
        "Fires for each secondary server and zone whose refresh attempts have "
        "failed several times in a row (estimated from the secondary's own SOA "
        "timers), or whose copy has expired. A secondary keeps serving its old "
        "copy until it expires and then answers SERVFAIL. Resolves when a "
        "transfer succeeds.",
    ),
    (
        RULE_TYPE_DNS_SECONDARY_ZONE_STALE,
        "DNS secondary zone stale",
        "warning",
        "Fires for each secondary server and zone with no successful refresh "
        "within a multiple of its SOA refresh interval, or whose copy expires "
        "within the configured window. Resolves on the next successful transfer.",
    ),
)


async def seed_dns_secondary_alert_rules() -> None:
    """Seed the #4732 rules, DISABLED by default.

    Neither reads anything on an install with no secondary zone, and each
    needs a threshold the operator should choose for their estate, so the
    operator opts in. Keyed on ``name``; one the operator renamed or enabled
    is never overridden.
    """
    from app.db import AsyncSessionLocal  # noqa: PLC0415
    from app.models.alerts import AlertRule  # noqa: PLC0415

    async with AsyncSessionLocal() as session:
        for rule_type, name, severity, description in _DNS_SECONDARY_RULES:
            existing = await session.scalar(select(AlertRule).where(AlertRule.name == name))
            if existing is not None:
                continue
            session.add(
                AlertRule(
                    name=name,
                    description=description,
                    rule_type=rule_type,
                    severity=severity,
                    enabled=False,
                    notify_syslog=True,
                    notify_webhook=True,
                    notify_smtp=False,
                )
            )
        await session.commit()


async def seed_dns_delegation_alert_rule() -> None:
    """Seed the #4736 rule, DISABLED by default.

    It reads the stored result of the scheduled delegation check, which is
    itself off until the operator turns it on, so the rule has nothing to say
    on a fresh install. Keyed on ``name``; one the operator renamed or
    enabled is never overridden.
    """
    from app.db import AsyncSessionLocal  # noqa: PLC0415
    from app.models.alerts import AlertRule  # noqa: PLC0415

    name = "DNS delegation unhealthy"
    async with AsyncSessionLocal() as session:
        if await session.scalar(select(AlertRule).where(AlertRule.name == name)) is None:
            session.add(
                AlertRule(
                    name=name,
                    description=(
                        "Fires for each zone whose parent's delegation no longer matches what "
                        "the zone serves: a lame nameserver, parent and zone NS sets that "
                        "differ, missing or stale glue, or a DS the zone does not sign with. "
                        "Resolves when the next scheduled check passes."
                    ),
                    rule_type=RULE_TYPE_DNS_DELEGATION_UNHEALTHY,
                    severity="warning",
                    enabled=False,
                    notify_syslog=True,
                    notify_webhook=True,
                    notify_smtp=False,
                )
            )
            await session.commit()


async def seed_agent_daemon_degraded_alert_rule() -> None:
    """Seed the #1067 rule, ENABLED by default.

    On by default for the same reason as ``agent_config_rejected``: it applies
    to every install that runs an agent, needs no configuration, and reads a
    state the agent itself reports about its own daemon. The failure it
    catches — a registered, heartbeating server whose daemon never started —
    is invisible on every other signal (the 2026-09-12 measurement read "seen
    1 minute ago, config ok" for twelve minutes on a member restarting every
    two), so leaving the alarm off would mean the operator has to already
    suspect the problem in order to find out about it. The five-minute grace
    keeps a normal first boot silent.

    Keyed on ``name``; an operator who disables or renames it is never
    overridden.
    """
    from app.db import AsyncSessionLocal  # noqa: PLC0415
    from app.models.alerts import AlertRule  # noqa: PLC0415

    async with AsyncSessionLocal() as session:
        existing = await session.scalar(
            select(AlertRule).where(AlertRule.name == _AGENT_DAEMON_DEGRADED_RULE_NAME)
        )
        if existing is not None:
            return
        session.add(
            AlertRule(
                name=_AGENT_DAEMON_DEGRADED_RULE_NAME,
                description=(
                    "Fires when a DNS or DHCP agent reports on its heartbeat that its "
                    "daemon is not serving (for example a DNS agent whose named start is "
                    "deferred because no configuration bundle has arrived) and has been "
                    "saying so for more than five minutes. The agent keeps heartbeating, "
                    "so the server stays reachable and healthy on every other signal "
                    "while it answers nothing. Auto-resolves when the agent reports the "
                    "daemon ok."
                ),
                rule_type=RULE_TYPE_AGENT_DAEMON_DEGRADED,
                severity="critical",
                enabled=True,
                notify_syslog=True,
                notify_webhook=True,
                notify_smtp=False,
            )
        )
        await session.commit()


_AGENT_BUNDLE_RENDER_FAILED_RULE_NAME = "Agent config bundle render failed"


async def seed_agent_bundle_render_failed_alert_rule() -> None:
    """Seed the #1111 rule, ENABLED by default, for the same reason as
    ``agent_config_rejected``: it applies to every install that runs a DNS
    agent, needs no configuration, and cannot false-fire — it reads the
    control plane's own verdict on a render it ran. The failure it catches
    (a saved config that never became a bundle) is invisible on every other
    signal: the agent is reachable, healthy, and reporting ``ok`` for the
    bundle it has. Keyed on ``name``; a renamed or disabled rule is never
    overridden.
    """
    from app.db import AsyncSessionLocal  # noqa: PLC0415
    from app.models.alerts import AlertRule  # noqa: PLC0415

    async with AsyncSessionLocal() as session:
        existing = await session.scalar(
            select(AlertRule).where(AlertRule.name == _AGENT_BUNDLE_RENDER_FAILED_RULE_NAME)
        )
        if existing is not None:
            return
        session.add(
            AlertRule(
                name=_AGENT_BUNDLE_RENDER_FAILED_RULE_NAME,
                description=(
                    "Fires when the control plane cannot render a DNS agent's config "
                    "bundle — the mirror image of a rejected apply — or when changes "
                    "have waited 10 minutes with no render landing (no worker "
                    "consuming the 'bundles' queue, or renders being killed). The "
                    "agent keeps serving its last bundle and reports ok for it, so the "
                    "server looks healthy on every other signal while the "
                    "configuration saved since is live nowhere. Critical when the "
                    "server has never had a bundle at all; warning while a previous "
                    "one is still served. Auto-resolves when a render catches up."
                ),
                rule_type=RULE_TYPE_AGENT_BUNDLE_RENDER_FAILED,
                severity="warning",
                enabled=True,
                notify_syslog=True,
                notify_webhook=True,
                notify_smtp=False,
            )
        )
        await session.commit()


_DNS_RECORD_OP_FAILED_RULE_NAME = "DNS record change not applied"


async def seed_dns_record_op_failed_alert_rule() -> None:
    """Seed the #1232 rule, ENABLED by default.

    Silent on every healthy install: an op only fails after ~45 minutes of
    backed-off retries. When it speaks, a record the operator saved is not
    being served and nothing else says so. Keyed on ``name``; an operator who
    disables or renames it is never overridden.
    """
    from app.db import AsyncSessionLocal  # noqa: PLC0415
    from app.models.alerts import AlertRule  # noqa: PLC0415

    async with AsyncSessionLocal() as session:
        existing = await session.scalar(
            select(AlertRule).where(AlertRule.name == _DNS_RECORD_OP_FAILED_RULE_NAME)
        )
        if existing is not None:
            return
        session.add(
            AlertRule(
                name=_DNS_RECORD_OP_FAILED_RULE_NAME,
                description=(
                    "Fires when a DNS agent could not apply a record change after "
                    "every retry (about 45 minutes of backed-off attempts). The record "
                    "is saved in SpatiumDDI but the server keeps answering with the "
                    "old data. A full config render or an agent restart sends it "
                    "again; a change the server itself refused needs the record "
                    "corrected first. "
                    "Auto-resolves 24 h after the last failure."
                ),
                rule_type=RULE_TYPE_DNS_RECORD_OP_FAILED,
                severity="warning",
                enabled=True,
                notify_syslog=True,
                notify_webhook=True,
                notify_smtp=False,
            )
        )
        await session.commit()


_DHCP_PACKETS_DROPPED_RULE_NAME = "DHCP packets dropped"


async def seed_dhcp_packets_dropped_alert_rule() -> None:
    """Seed the #980 rule, ENABLED by default.

    On by default for the same reason as ``agent_config_rejected``, and not
    for the reason the DNS-anomaly rules are seeded off. Those are off
    because they need an optional subsystem (agent-based BIND9) before they
    can say anything; this one reads a counter every Kea agent reports
    unconditionally, needs no configuration, and cannot false-fire — a
    non-zero ``socket_drop`` is not an inference from a threshold, it is the
    kernel saying it threw a packet away.

    #2889 added ``queue_evicted``, the same loss one stage later. Kea 3.2.1
    counts it itself (#6297). On a Kea that does not, it IS an inference:
    arrivals less the two counters that account for them, reported only once
    a second sample has confirmed it, so a backlog in flight at one read does
    not reach this rule. Its residual false positives are documented in
    ``docs/features/DHCP.md``.

    "Cannot false-fire" is only true because the evaluator never reads
    ``receive_drop``. Counting ``receive_drop`` as well would make a
    default-on rule fire permanently on any install using the DHCP MAC
    blocklist, since Kea counts a ``DROP``-class match there — the kind of
    alarm that trains operators to ignore the feed.

    It also cannot be found by an operator who does not already suspect it.
    A server dropping packets in its socket buffer is reachable, heartbeats
    normally, passes its health check, has free addresses, and answers 100 %
    of what it reads; the only symptom is clients taking multiple retransmit
    rounds to get an address, which looks like a client-side or network
    problem from here. Seeding this off would mean the alarm arrives only
    after somebody has already diagnosed the thing it exists to diagnose.

    Servers whose agent cannot report the counters are skipped by the
    evaluator, not alarmed on — see
    :func:`_matching_dhcp_packets_dropped_subjects`.

    Keyed on ``name``; an operator who disables or renames it is never
    overridden.
    """
    from app.db import AsyncSessionLocal  # noqa: PLC0415
    from app.models.alerts import AlertRule  # noqa: PLC0415

    async with AsyncSessionLocal() as session:
        existing = await session.scalar(
            select(AlertRule).where(AlertRule.name == _DHCP_PACKETS_DROPPED_RULE_NAME)
        )
        if existing is not None:
            return
        session.add(
            AlertRule(
                name=_DHCP_PACKETS_DROPPED_RULE_NAME,
                description=(
                    "Fires when the kernel discarded DHCP packets before the server "
                    "could read them — its receive buffer filled, usually because the "
                    "node is short of CPU — or when the server read DHCPv4 requests and "
                    "then evicted them from its full packet queue during a burst, "
                    "or, on an HA pair, dropped them while too many waited for the "
                    "partner. "
                    "Invisible to every other signal: the server "
                    "stays reachable and healthy and answers 100% of what reaches it, "
                    "while clients wait out retransmit rounds. Does NOT fire on packets "
                    "Kea read and discarded, because that figure also counts deliberate "
                    "drops (a blocklisted MAC, an HA standby declining an out-of-scope "
                    "query); those are reported alongside but are not faults. "
                    "Auto-resolves once a window passes with no loss. Set the rule's "
                    "minimum-count threshold to alert only past a number of packets."
                ),
                rule_type=RULE_TYPE_DHCP_PACKETS_DROPPED,
                severity="warning",
                enabled=True,
                notify_syslog=True,
                notify_webhook=True,
                notify_smtp=False,
            )
        )
        await session.commit()


_DHCP_DISCOVER_FLOOD_RULE_NAME = "DHCP DISCOVER flood"


async def seed_dhcp_discover_flood_alert_rule() -> None:
    """Seed the #4737 rule, DISABLED by default.

    Off for two reasons that are not the "optional subsystem" one. The threshold
    is a fact about the site, and a default that is right for an office is
    noise on a conference network. And the rule reads nothing until a DHCP
    agent runs the DISCOVER watch, which watching every DHCP transaction makes
    an opt-in; enabling the rule is that opt-in (#5704: the bundle carries it
    to the Kea agents), and the watch needs ``CAP_NET_RAW`` like the other
    sniffers.

    Keyed on ``name``; an operator who enables, edits or renames it is never
    overridden.
    """
    from app.db import AsyncSessionLocal  # noqa: PLC0415
    from app.models.alerts import AlertRule  # noqa: PLC0415

    async with AsyncSessionLocal() as session:
        existing = await session.scalar(
            select(AlertRule).where(AlertRule.name == _DHCP_DISCOVER_FLOOD_RULE_NAME)
        )
        if existing is not None:
            return
        session.add(
            AlertRule(
                name=_DHCP_DISCOVER_FLOOD_RULE_NAME,
                description=(
                    "Fires when one client MAC sends DHCPDISCOVERs faster than the "
                    "threshold per minute, or (optionally) when one relay forwards "
                    "DISCOVERs for many distinct MACs in a window -- the shapes of a "
                    "misbehaving device and of a MAC-rotating flood, both of which "
                    "drain a pool long before the pool-utilisation alerts fire. "
                    "Enabling it starts the Kea agents' DISCOVER watch; a server "
                    "whose agent does not run it (a Windows DHCP server cannot) has "
                    "nothing to report and is never alarmed on. "
                    "Auto-resolves once the source stops."
                ),
                rule_type=RULE_TYPE_DHCP_DISCOVER_FLOOD,
                threshold_percent=_DHCP_DISCOVER_PER_MIN_DEFAULT,
                severity="warning",
                enabled=False,
                notify_syslog=True,
                notify_webhook=True,
                notify_smtp=False,
            )
        )
        await session.commit()


_DNS_NXDOMAIN_SPIKE_RULE_NAME = "DNS NXDOMAIN spike"
_DNS_QUERY_RATE_SPIKE_RULE_NAME = "DNS query-rate spike"


async def seed_dns_query_anomaly_alert_rules() -> None:
    """Seed the two DNS query-anomaly rules (issue #371), DISABLED by default.

    Like the firewall-stalled rule, these are seeded off so their existence is
    discoverable in the Alerts UI without firing on installs that don't run
    agent-based BIND9 (and therefore have no ``dns_metric_sample`` data). Keyed
    on ``rule_type`` so an operator who enables / renames either is never
    overridden by a later boot.
    """
    from app.db import AsyncSessionLocal  # noqa: PLC0415
    from app.models.alerts import AlertRule  # noqa: PLC0415

    seeds = [
        {
            "name": _DNS_NXDOMAIN_SPIKE_RULE_NAME,
            "rule_type": RULE_TYPE_DNS_NXDOMAIN_SPIKE,
            "description": (
                "Fires when a DNS server's NXDOMAIN responses reach "
                f"threshold_percent% of total queries (default "
                f"{_DNS_NXDOMAIN_RATIO_DEFAULT}%) AND the absolute NXDOMAIN "
                f"count clears min_free_addresses (default "
                f"{_DNS_NXDOMAIN_MIN_COUNT_DEFAULT}, the low-traffic guard) "
                "over a 15-minute window. Catches DGA malware beacons, broken "
                "clients, and mistyped-search-domain storms. Auto-resolves when "
                "the ratio falls back under threshold."
            ),
            "threshold_percent": _DNS_NXDOMAIN_RATIO_DEFAULT,
            "min_free_addresses": _DNS_NXDOMAIN_MIN_COUNT_DEFAULT,
        },
        {
            "name": _DNS_QUERY_RATE_SPIKE_RULE_NAME,
            "rule_type": RULE_TYPE_DNS_QUERY_RATE_SPIKE,
            "description": (
                "Fires when a DNS server's query total over the last 15 minutes "
                "exceeds the prior 15-minute window by threshold_percent% "
                f"(default {_DNS_QUERY_RATE_SPIKE_PCT_DEFAULT}% = ×3) AND clears "
                f"the min_free_addresses absolute floor (default "
                f"{_DNS_QUERY_RATE_MIN_DEFAULT}, so tiny servers don't page on a "
                "3→9 'spike'). Auto-resolves when the rate settles."
            ),
            "threshold_percent": _DNS_QUERY_RATE_SPIKE_PCT_DEFAULT,
            "min_free_addresses": _DNS_QUERY_RATE_MIN_DEFAULT,
        },
        {
            "name": "DNS rate limiting actively dropping",
            "rule_type": RULE_TYPE_DNS_RATE_LIMIT_DROPPING,
            "description": (
                "Fires when a BIND9 server's Response Rate Limiting drops more "
                "than min_free_addresses responses (default "
                f"{_DNS_RATE_LIMIT_DROP_MIN_DEFAULT}) over a 15-minute window — "
                "the server is actively shedding a query flood, i.e. likely "
                "under a DNS amplification attempt. Needs RRL enabled on the "
                "server group (issue #146 Phase 1). Auto-resolves when the flood "
                "subsides. threshold_percent is unused."
            ),
            "threshold_percent": None,
            "min_free_addresses": _DNS_RATE_LIMIT_DROP_MIN_DEFAULT,
        },
    ]
    async with AsyncSessionLocal() as session:
        for seed in seeds:
            existing = await session.scalar(
                select(AlertRule).where(AlertRule.rule_type == seed["rule_type"])
            )
            if existing is not None:
                continue
            session.add(
                AlertRule(
                    name=seed["name"],
                    description=seed["description"],
                    rule_type=seed["rule_type"],
                    threshold_percent=seed["threshold_percent"],
                    min_free_addresses=seed["min_free_addresses"],
                    severity="warning",
                    enabled=False,
                    notify_syslog=True,
                    notify_webhook=True,
                    notify_smtp=False,
                )
            )
        await session.commit()


async def seed_ip_hygiene_alert_rules() -> None:
    """Seed the three IP-reconciliation hygiene rules (issue #369), DISABLED by
    default so installs that don't run discovery aren't suddenly paged. Keyed on
    ``rule_type`` — an operator who enables / renames one is never overridden.
    """
    from app.db import AsyncSessionLocal  # noqa: PLC0415
    from app.models.alerts import AlertRule  # noqa: PLC0415

    seeds = [
        {
            "name": "IP free but responding",
            "rule_type": RULE_TYPE_IP_FREE_BUT_RESPONDING,
            "description": (
                "Fires on an IP marked 'available' that answered on the wire "
                f"within threshold_days (default {_FREE_RESPONDING_RECENCY_DAYS}) "
                "— IPAM thinks it's free but a host is using it. Reclaim it or "
                "investigate. Needs subnet discovery (ping/ARP sweep or SNMP)."
            ),
            "threshold_days": _FREE_RESPONDING_RECENCY_DAYS,
            "severity": "warning",
        },
        {
            "name": "Stale reservation",
            "rule_type": RULE_TYPE_STALE_RESERVATION,
            "description": (
                "Fires on a reserved / static_dhcp IP not seen on the wire for "
                f"more than threshold_days (default {_STALE_RESERVATION_DAYS}). "
                "The reservation-aware companion to the stale-IP alert (which is "
                "allocated-only). Verify the host or release the reservation."
            ),
            "threshold_days": _STALE_RESERVATION_DAYS,
            "severity": "info",
        },
        {
            "name": "Unknown MAC in static range",
            "rule_type": RULE_TYPE_UNKNOWN_MAC_IN_STATIC_RANGE,
            "description": (
                "Fires when a reserved / static_dhcp IP is answered by a MAC that "
                "differs from the one recorded on the row, observed within "
                f"threshold_days (default {_SQUAT_RECENCY_DAYS}) — a squatter or a "
                "device that moved. Needs subnet discovery (ping/ARP or SNMP)."
            ),
            "threshold_days": _SQUAT_RECENCY_DAYS,
            "severity": "warning",
        },
    ]
    async with AsyncSessionLocal() as session:
        for seed in seeds:
            existing = await session.scalar(
                select(AlertRule).where(AlertRule.rule_type == seed["rule_type"])
            )
            if existing is not None:
                continue
            session.add(
                AlertRule(
                    name=seed["name"],
                    description=seed["description"],
                    rule_type=seed["rule_type"],
                    threshold_days=seed["threshold_days"],
                    severity=seed["severity"],
                    enabled=False,
                    notify_syslog=True,
                    notify_webhook=True,
                    notify_smtp=False,
                )
            )
        await session.commit()


async def seed_rogue_dhcp_alert_rule() -> None:
    """Seed the singleton ``rogue_dhcp`` rule (issue #370), DISABLED by default.

    Meaningful only once an operator turns on the agent's active DHCP probe
    (``DHCP_ROGUE_PROBE_ENABLED=1``); seeding it off makes it discoverable in
    the Alerts UI without firing on installs that never opt in. Keyed on
    ``rule_type`` — an operator who enables / renames it is never overridden.
    """
    from app.db import AsyncSessionLocal  # noqa: PLC0415
    from app.models.alerts import AlertRule  # noqa: PLC0415

    async with AsyncSessionLocal() as session:
        existing = await session.scalar(
            select(AlertRule).where(AlertRule.rule_type == RULE_TYPE_ROGUE_DHCP)
        )
        if existing is not None:
            return
        session.add(
            AlertRule(
                name="Rogue DHCP server",
                description=(
                    "Fires when the DHCP agent's active probe sees an OFFER from "
                    "a DHCP server that isn't a known group member and isn't on "
                    "the responder allowlist — a rogue or misconfigured DHCP "
                    "server on the segment. Auto-resolves when the responder "
                    "stops appearing or is acknowledged. Enable once the probe "
                    "(DHCP_ROGUE_PROBE_ENABLED) is on."
                ),
                rule_type=RULE_TYPE_ROGUE_DHCP,
                threshold_days=_ROGUE_DHCP_RECENCY_DAYS,
                severity="warning",
                enabled=False,
                notify_syslog=True,
                notify_webhook=True,
                notify_smtp=False,
            )
        )
        await session.commit()


async def seed_wol_wake_failed_alert_rule() -> None:
    """Seed the singleton ``wol_wake_failed`` rule (issue #596), DISABLED by default.

    Meaningful only once an operator arms post-wake verify on a schedule
    (``verify_enabled``); seeding it off makes it discoverable in the Alerts UI
    without paging anyone on installs that never opt in. Keyed on ``rule_type`` —
    an operator who enables / renames it is never overridden.
    """
    from app.db import AsyncSessionLocal  # noqa: PLC0415
    from app.models.alerts import AlertRule  # noqa: PLC0415

    async with AsyncSessionLocal() as session:
        existing = await session.scalar(
            select(AlertRule).where(AlertRule.rule_type == RULE_TYPE_WOL_WAKE_FAILED)
        )
        if existing is not None:
            return
        session.add(
            AlertRule(
                name="Wake-on-LAN verify failed",
                description=(
                    "Fires when a Wake-on-LAN schedule's latest verified run left "
                    "hosts that never came up, and they are still not visible on "
                    "the network. One event per schedule (not per run), carrying "
                    "the blast-radius rollup. Auto-resolves once the stragglers "
                    "are seen, or after a clean run. Requires post-wake verify on "
                    "the schedule; mute a noisy one with its "
                    "'alert on wake failure' toggle."
                ),
                rule_type=RULE_TYPE_WOL_WAKE_FAILED,
                threshold_days=_WOL_WAKE_FAILED_RECENCY_DAYS,
                severity="warning",
                enabled=False,
                notify_syslog=True,
                notify_webhook=True,
                notify_smtp=False,
            )
        )
        await session.commit()


async def seed_rogue_ra_alert_rule() -> None:
    """Seed the singleton ``rogue_ra`` rule (issue #524), DISABLED by default.

    Meaningful only once an operator turns on the agent's passive RA sniffer
    (``DHCP_RA_SNIFFER_ENABLED=1``); seeding it off makes it discoverable in
    the Alerts UI without firing on installs that never opt in. Keyed on
    ``rule_type`` — an operator who enables / renames it is never overridden.
    """
    from app.db import AsyncSessionLocal  # noqa: PLC0415
    from app.models.alerts import AlertRule  # noqa: PLC0415

    async with AsyncSessionLocal() as session:
        existing = await session.scalar(
            select(AlertRule).where(AlertRule.rule_type == RULE_TYPE_ROGUE_RA)
        )
        if existing is not None:
            return
        session.add(
            AlertRule(
                name="Rogue IPv6 router (RA)",
                description=(
                    "Fires when the DHCP agent's passive RA sniffer sees a Router "
                    "Advertisement from an IPv6 router that isn't on the RA "
                    "allowlist — a rogue or misconfigured router on the segment. "
                    "Auto-resolves when the router stops appearing or is "
                    "acknowledged. Enable once the sniffer "
                    "(DHCP_RA_SNIFFER_ENABLED) is on."
                ),
                rule_type=RULE_TYPE_ROGUE_RA,
                threshold_days=_ROGUE_RA_RECENCY_DAYS,
                severity="warning",
                enabled=False,
                notify_syslog=True,
                notify_webhook=True,
                notify_smtp=False,
            )
        )
        await session.commit()


async def seed_new_mac_seen_alert_rule() -> None:
    """Seed the singleton ``new_mac_seen`` rule (issue #459), DISABLED by default.

    The companion to the ``security.new_device_watch`` feature module: noisy
    until the operator runs a baseline import to mark the existing fleet as
    ``known``, so it seeds off and discoverable in the Alerts UI. Keyed on
    ``rule_type`` — an operator who enables / renames it is never overridden.
    Excludes locally-administered (randomised) MACs by default (``classification``
    left NULL; set to ``"all"`` to include them).
    """
    from app.db import AsyncSessionLocal  # noqa: PLC0415
    from app.models.alerts import AlertRule  # noqa: PLC0415

    async with AsyncSessionLocal() as session:
        existing = await session.scalar(
            select(AlertRule).where(AlertRule.rule_type == RULE_TYPE_NEW_MAC_SEEN)
        )
        if existing is not None:
            return
        session.add(
            AlertRule(
                name="New device on the network",
                description=(
                    "Fires when a MAC address never seen before appears on the "
                    "network (via a DHCP lease, SNMP ARP/FDB, the ping/ARP sweep, "
                    "or the opt-in L2 sniffer) and is not allowlisted or part of "
                    "the allocated fleet. Auto-resolves when the MAC is "
                    "acknowledged, allowlisted, or ages out of the window. "
                    "Enable once new-device watch (security.new_device_watch) is "
                    "on and you've run a baseline import. Randomised (privacy) "
                    "MACs are skipped by default."
                ),
                rule_type=RULE_TYPE_NEW_MAC_SEEN,
                threshold_days=_NEW_MAC_SEEN_RECENCY_DAYS,
                severity="info",
                enabled=False,
                notify_syslog=True,
                notify_webhook=True,
                notify_smtp=False,
            )
        )
        await session.commit()


async def seed_bgp_hijack_alert_rules() -> None:
    """Seed the two ``bgp_prefix_hijack`` / ``bgp_more_specific_announced``
    rules (issue #527), DISABLED by default.

    External-signal rules over the global routing table are noisy until
    the operator has curated the tracked-prefix + allowlist set, so they
    seed off (matching the ``rogue_dhcp`` / ``rogue_ra`` precedent) —
    discoverable in the Alerts UI without firing on installs that never
    turn on BGP monitoring (``PlatformSettings.bgp_monitoring_enabled``).
    Keyed on ``rule_type``; an operator who enables / renames one is
    never overridden.
    """
    from app.db import AsyncSessionLocal  # noqa: PLC0415
    from app.models.alerts import AlertRule  # noqa: PLC0415

    seeds = (
        (
            RULE_TYPE_BGP_PREFIX_HIJACK,
            "BGP prefix hijack",
            (
                "Fires when an unexpected origin AS is observed announcing one "
                "of your tracked prefixes on the public routing table (RIPEstat "
                "poll, or the optional RIS Live feed). Severity escalates to "
                "critical when RPKI says the announcement is invalid, warning "
                "when RPKI coverage is unknown. Auto-resolves when the "
                "announcement delists or is acknowledged. Enable once BGP "
                "monitoring is on: the bgp_monitoring_enabled platform setting, "
                "set through the settings API (the console has no switch for it)."
            ),
        ),
        (
            RULE_TYPE_BGP_MORE_SPECIFIC,
            "BGP more-specific announced",
            (
                "Fires when an unexpected origin AS announces a MORE-SPECIFIC "
                "sub-prefix of one of your tracked prefixes — the classic "
                "sub-prefix hijack that wins BGP best-path by longest match. "
                "Severity escalates on RPKI-invalid. Auto-resolves when the "
                "sub-prefix delists or is acknowledged. Enable once BGP "
                "monitoring is on."
            ),
        ),
    )

    async with AsyncSessionLocal() as session:
        for rule_type, name, description in seeds:
            existing = await session.scalar(
                select(AlertRule).where(AlertRule.rule_type == rule_type)
            )
            if existing is not None:
                continue
            session.add(
                AlertRule(
                    name=name,
                    description=description,
                    rule_type=rule_type,
                    severity="warning",
                    enabled=False,
                    notify_syslog=True,
                    notify_webhook=True,
                    notify_smtp=False,
                )
            )
        await session.commit()


async def seed_bgp_lg_alert_rules() -> None:
    """Seed the six ``bgp_lg_*`` rules (issue #566 Phase 5), DISABLED by
    default — the Looking Glass collector needs an operator-configured
    peer (and, for unexpected_origin/more_specific, at least one
    BGPTrackedPrefix owned-prefix row from the #527 UI) before any of
    these mean anything. Discoverable-but-off, matching the
    bgp_prefix_hijack / bgp_more_specific_announced precedent
    (``seed_bgp_hijack_alert_rules`` above). Keyed on ``rule_type``; an
    operator who enables/renames one is never overridden.
    """
    from app.db import AsyncSessionLocal  # noqa: PLC0415
    from app.models.alerts import AlertRule  # noqa: PLC0415

    seeds: tuple[tuple[str, str, str, int | None], ...] = (
        (
            RULE_TYPE_BGP_LG_SESSION_DOWN,
            "BGP Looking Glass session down",
            (
                "Fires when a configured Looking Glass peer session drops out of "
                "Established for longer than a short grace window. Shows the last "
                "known prefix count and cross-references the owning collector's "
                "own health. Auto-resolves the moment the session re-establishes. "
                "Enable once you've configured at least one peer under "
                "Network → BGP Looking Glass."
            ),
            None,
        ),
        (
            RULE_TYPE_BGP_LG_RPKI_INVALID_ROUTE,
            "BGP Looking Glass RPKI-invalid route",
            (
                "Fires when a route in YOUR live routing table (not the public "
                "table — see the separate BGP prefix hijack rule for that) has an "
                "RPKI status of invalid: a ROA covers the prefix but does not "
                "authorise the observed origin/length. Always critical severity. "
                "Auto-resolves when the route withdraws or its RPKI status "
                "changes. The strongest in-network leak/misconfig signal."
            ),
            None,
        ),
        (
            RULE_TYPE_BGP_LG_UNEXPECTED_ORIGIN,
            "BGP Looking Glass unexpected origin",
            (
                "Fires when one of your tracked/owned prefixes (configured under "
                "an ASN's Tracked Prefixes — the same list the BGP prefix hijack "
                "rule reads) is learned in your OWN live table with an origin ASN "
                "outside the expected/allowlisted set. Catches internal leaks and "
                "fat-fingered redistribution before they reach the public table. "
                "Requires at least one enabled tracked prefix to ever fire."
            ),
            None,
        ),
        (
            RULE_TYPE_BGP_LG_MORE_SPECIFIC,
            "BGP Looking Glass more-specific announced",
            (
                "Fires when a route strictly more-specific than one of your "
                "tracked/owned aggregates is learned in your live table with an "
                "unexpected origin ASN — the classic internal sub-prefix leak "
                "that wins best-path over your aggregate via longest-match. "
                "Requires at least one enabled tracked prefix to ever fire."
            ),
            None,
        ),
        (
            RULE_TYPE_BGP_LG_ROUTE_FLAP,
            "BGP Looking Glass route flap",
            (
                "Fires when a learned route's flap count (announce/withdraw "
                "churn) crosses the configured threshold (Threshold %, reused "
                "here as a raw flap-count floor — default 5) with the most "
                "recent flap inside the trailing ~10 minutes. Auto-resolves once "
                "the route stops flapping for that window."
            ),
            _BGP_LG_FLAP_COUNT_DEFAULT,
        ),
        (
            RULE_TYPE_BGP_LG_MISSING_ADVERTISEMENT,
            "BGP Looking Glass missing advertisement",
            (
                "Fires when a subnet flagged 'should advertise via BGP' "
                "(Subnet.bgp_should_advertise) has no active learned route "
                "covering it across any configured peer — catches 'why is this "
                "network unreachable' before the tickets come in. Requires "
                "flagging at least one subnet as bgp_should_advertise=true to "
                "ever fire."
            ),
            None,
        ),
    )

    async with AsyncSessionLocal() as session:
        for rule_type, name, description, default_threshold in seeds:
            existing = await session.scalar(
                select(AlertRule).where(AlertRule.rule_type == rule_type)
            )
            if existing is not None:
                continue
            session.add(
                AlertRule(
                    name=name,
                    description=description,
                    rule_type=rule_type,
                    severity="warning",
                    enabled=False,
                    notify_syslog=True,
                    notify_webhook=True,
                    notify_smtp=False,
                    threshold_percent=default_threshold,
                )
            )
        await session.commit()


async def seed_builtin_compliance_alert_rules() -> None:
    """Insert the three disabled compliance-change rules on first
    boot. Idempotent — only inserts a row when no rule with the same
    ``(rule_type, classification)`` pair already exists.

    Operators who toggle / rename / re-author one of these are never
    overridden, because the seed key is the ``classification`` value
    rather than ``name``. Renaming "PCI scope changes" → "PCI v4
    cardholder data audit hook" still suppresses the seed.
    """
    from app.db import AsyncSessionLocal  # noqa: PLC0415 — late import to dodge cycles

    async with AsyncSessionLocal() as session:
        for seed in _COMPLIANCE_RULE_SEEDS:
            existing = await session.scalar(
                select(AlertRule).where(
                    AlertRule.rule_type == seed["rule_type"],
                    AlertRule.classification == seed["classification"],
                )
            )
            if existing is not None:
                continue
            session.add(
                AlertRule(
                    name=seed["name"],
                    description=seed["description"],
                    rule_type=seed["rule_type"],
                    classification=seed["classification"],
                    change_scope=seed["change_scope"],
                    severity=seed["severity"],
                    enabled=False,
                    notify_syslog=True,
                    notify_webhook=True,
                    notify_smtp=False,
                )
            )
        await session.commit()


# ── Delivery ───────────────────────────────────────────────────────────────


def _severity_to_syslog(severity: str) -> int:
    """Map alert severity → RFC 5424 severity (mirrors audit_forward)."""
    if severity == "critical":
        return 2  # crit
    if severity == "warning":
        return 4  # warning
    return 6  # info


async def _deliver(
    rule: AlertRule,
    event: AlertEvent,
    targets: list[dict[str, Any]],
) -> tuple[bool, bool, bool]:
    """Fan an event out to every audit-forward target whose ``kind``
    matches an enabled rule channel. Returns
    ``(delivered_syslog, delivered_webhook, delivered_smtp)`` as
    booleans suitable for stamping onto the event row.

    Per-target ``min_severity`` / ``resource_types`` filters still
    apply via ``_deliver_to_target``. A dead target isolates to its
    own row; the others still see the event.

    A kind's flag is set only when at least one target of that kind
    reports ``delivered`` (#1577) — a filtered target, a misconfigured
    one, or one whose transport failed must not stamp the receipt.
    """
    delivered_syslog = False
    delivered_webhook = False
    delivered_smtp = False

    payload: dict[str, Any] = {
        "kind": "alert",
        "rule_id": str(rule.id),
        "rule_name": rule.name,
        "rule_type": rule.rule_type,
        "severity": event.severity,
        "fired_at": event.fired_at.isoformat(),
        "subject_type": event.subject_type,
        "subject_id": event.subject_id,
        "subject_display": event.subject_display,
        "message": event.message,
    }

    for target in targets:
        kind = target.get("kind")
        if kind == "syslog" and not rule.notify_syslog:
            continue
        if kind == "webhook" and not rule.notify_webhook:
            continue
        if kind == "smtp" and not rule.notify_smtp:
            continue
        try:
            outcome = await audit_forward._deliver_to_target(target, payload)  # noqa: SLF001
            if outcome != audit_forward.DELIVERED:
                continue
            if kind == "syslog":
                delivered_syslog = True
            elif kind == "webhook":
                delivered_webhook = True
            elif kind == "smtp":
                delivered_smtp = True
        except Exception as exc:  # noqa: BLE001
            logger.warning(
                "alert_deliver_failed",
                rule=str(rule.id),
                event=str(event.id),
                target=target.get("name"),
                kind=kind,
                error=str(exc),
            )

    return delivered_syslog, delivered_webhook, delivered_smtp


# ── Deferred delivery (#2261) ──────────────────────────────────────────────
#
# A page that goes out for an event the database never stored is the worst
# outcome this module can produce: the operator is paged for something that
# does not exist under /alerts, and because nothing was stored the next pass
# finds no open event and pages again — every 60 s, and up to four times per
# tick once Celery's autoretry joins in. So inside an evaluator pass an event
# is never delivered before the transaction that opened it has COMMITTED.
#
# The openers below (``evaluate_all`` and its transition-rule helpers, the
# conformity engine) call :func:`_deliver_or_defer`. Under
# :func:`defer_deliveries` that only queues the event; the caller commits, then
# hands the queue to :func:`deliver_deferred`. Called outside that context it
# delivers immediately, which is what a direct caller of a helper gets.
#
# Queuing stamps ``delivery_pending_since`` on the event, so the stamp is
# committed with it. A sender CLAIMS the event before sending — a conditional
# UPDATE clearing the stamp, committed — so exactly one sender ever sends a
# given queued delivery. A worker killed between the pass's commit and the
# claim leaves the stamp set; :func:`redeliver_stranded`, run at the end of
# every pass, claims and sends any stamp older than
# ``_REDELIVER_AFTER``. The result is effectively-once: the only window that
# loses a page is between a claim's commit and the send it precedes (no I/O in
# between), and nothing ever sends the same queued delivery twice.

_DEFERRED_DELIVERIES: ContextVar[list[tuple[AlertRule, AlertEvent]] | None] = ContextVar(
    "alert_deferred_deliveries", default=None
)


@contextmanager
def defer_deliveries() -> Iterator[list[tuple[AlertRule, AlertEvent]]]:
    """Queue every delivery made inside the block instead of sending it.

    Yields the queue. The caller commits the events, then passes the queue
    to :func:`deliver_deferred`. Nested blocks each get their own queue, so a
    caller can drop the queue of a unit of work it rolled back.
    """
    pending: list[tuple[AlertRule, AlertEvent]] = []
    token = _DEFERRED_DELIVERIES.set(pending)
    try:
        yield pending
    finally:
        _DEFERRED_DELIVERIES.reset(token)


async def _deliver_or_defer(
    rule: AlertRule,
    event: AlertEvent,
    targets: list[dict[str, Any]],
) -> tuple[bool, bool, bool]:
    """:func:`_deliver`, or queue it when inside :func:`defer_deliveries`.

    A queued event reports no receipts yet; :func:`deliver_deferred` ORs the
    real ones in after the commit. Queuing stamps ``delivery_pending_since``
    (committed with the event) so a delivery the worker never got to is found
    by :func:`redeliver_stranded`.
    """
    pending = _DEFERRED_DELIVERIES.get()
    if pending is None:
        return await _deliver(rule, event, targets)
    event.delivery_pending_since = datetime.now(UTC)
    pending.append((rule, event))
    return False, False, False


# A queued delivery still unclaimed this long after it was queued is taken to
# be stranded. Far longer than any pass's own delivery loop should take, so a
# slow pass is not raced by the next one's sweep; and the claim makes that
# race harmless anyway — only one of them can send.
_REDELIVER_AFTER = timedelta(minutes=10)
# Upper bound on stranded events re-sent per pass.
_REDELIVER_BATCH = 200


async def _claim_delivery(db: AsyncSession, event_id: uuid.UUID) -> bool:
    """Atomically take the right to send a queued delivery, and commit it.

    True when this caller cleared ``delivery_pending_since``; False when it
    was already NULL (another sender claimed it). Committing BEFORE the send
    is what makes a delivery at-most-once per queuing.
    """
    claimed = (
        await db.execute(
            update(AlertEvent)
            .where(AlertEvent.id == event_id, AlertEvent.delivery_pending_since.is_not(None))
            .values(delivery_pending_since=None)
            .returning(AlertEvent.id)
            .execution_options(synchronize_session=False)
        )
    ).scalar_one_or_none()
    await db.commit()
    return claimed is not None


async def _send_claimed(
    db: AsyncSession,
    pending: list[tuple[AlertRule, AlertEvent]],
    targets: list[dict[str, Any]],
) -> tuple[int, int, int]:
    """Claim, send and record each event in turn; one commit per step.

    Per-event commits keep the window in which a concurrent sweep could see an
    unclaimed stamp down to one event, and keep a failed commit from losing
    the receipts of events already sent. A failed commit stops the loop: a
    rollback expires every loaded object, and the events not yet claimed keep
    their stamp, so the sweep sends them later.
    """
    syslog = webhook = smtp = 0
    for rule, event in pending:
        try:
            if not sa_inspect(event).persistent:
                continue
            set_committed_value(event, "delivery_pending_since", None)
            if not await _claim_delivery(db, event.id):
                continue
            ds, dw, dm = await _deliver(rule, event, targets)
            # OR-in: an escalation re-delivery must not clear a receipt the
            # opening delivery set.
            event.delivered_syslog = event.delivered_syslog or ds
            event.delivered_webhook = event.delivered_webhook or dw
            event.delivered_smtp = event.delivered_smtp or dm
            syslog += int(ds)
            webhook += int(dw)
            smtp += int(dm)
            await db.commit()
        except SQLAlchemyError as exc:
            logger.warning("alert_delivery_receipts_not_stored", error=str(exc))
            await db.rollback()
            break
    return syslog, webhook, smtp


async def deliver_deferred(
    db: AsyncSession,
    pending: list[tuple[AlertRule, AlertEvent]],
    targets: list[dict[str, Any]] | None = None,
) -> tuple[int, int, int]:
    """Deliver queued events that are now stored, and commit their receipts.

    Call only after the transaction that opened the events has committed.
    An event that is not persistent (its insert was rolled back) is skipped:
    delivering it is exactly the page-for-nothing this exists to prevent. Each
    event is claimed before it is sent, so an event a stranded-delivery sweep
    already took is not sent twice.

    Returns ``(syslog, webhook, smtp)`` delivery counts. A failed commit is
    logged, not raised: the events are already stored, the unsent ones keep
    their stamp for :func:`redeliver_stranded`, and raising would only hand
    the pass to Celery's autoretry for nothing.
    """
    if not pending:
        return 0, 0, 0
    if targets is None:
        targets = await audit_forward._load_targets()  # noqa: SLF001
    return await _send_claimed(db, pending, targets)


async def redeliver_stranded(
    db: AsyncSession,
    targets: list[dict[str, Any]] | None = None,
    *,
    now: datetime | None = None,
) -> tuple[int, int, int]:
    """Send queued deliveries a dead worker never got to (#2261).

    Picks events whose ``delivery_pending_since`` is older than
    ``_REDELIVER_AFTER`` and sends each through the same claim as
    :func:`deliver_deferred`, so it can never double-send with a pass that is
    merely slow. An event that has since resolved, or whose rule is now
    disabled, is claimed and dropped rather than paged: the condition it
    reported is over, or the operator turned the rule off. Idempotent — a
    second call finds nothing left to claim.
    """
    cutoff = (now or datetime.now(UTC)) - _REDELIVER_AFTER
    rows = (
        await db.execute(
            select(AlertEvent, AlertRule)
            .join(AlertRule, AlertRule.id == AlertEvent.rule_id)
            .where(
                AlertEvent.delivery_pending_since.is_not(None),
                AlertEvent.delivery_pending_since < cutoff,
            )
            .order_by(AlertEvent.delivery_pending_since)
            .limit(_REDELIVER_BATCH)
        )
    ).all()
    if not rows:
        await db.commit()
        return 0, 0, 0
    send: list[tuple[AlertRule, AlertEvent]] = []
    for event, rule in rows:
        if event.resolved_at is not None or not rule.enabled:
            await _claim_delivery(db, event.id)
            set_committed_value(event, "delivery_pending_since", None)
            continue
        send.append((rule, event))
    logger.warning("alert_redelivering_stranded", count=len(send), dropped=len(rows) - len(send))
    if not send:
        return 0, 0, 0
    if targets is None:
        targets = await audit_forward._load_targets()  # noqa: SLF001
    return await _send_claimed(db, send, targets)


# ── Main entry point ───────────────────────────────────────────────────────


_TLS_CERT_RULE_SEEDS: list[dict[str, object]] = [
    {
        "name": "TLS cert expiring",
        "rule_type": RULE_TYPE_TLS_CERT_EXPIRING,
        "severity": "warning",
        "threshold_days": 30,
        "description": (
            "Fires when a monitored TLS endpoint's served certificate is "
            "within threshold_days of expiry. Severity escalates info → "
            "warning → critical as the expiry nears. Auto-resolves on renewal."
        ),
    },
    {
        "name": "TLS cert chain invalid",
        "rule_type": RULE_TYPE_TLS_CERT_CHAIN_INVALID,
        "severity": "critical",
        "threshold_days": None,
        "description": (
            "Fires when a monitored endpoint's certificate is reachable and "
            "unexpired but not usable: an untrusted chain (self-signed / wrong "
            "CA / broken chain) or a trusted cert served for the wrong hostname "
            "(SAN/CN mismatch). Expiry is covered by the expiring rule. "
            "Auto-resolves once the cert validates and matches the hostname."
        ),
    },
    {
        "name": "TLS cert unreachable",
        "rule_type": RULE_TYPE_TLS_CERT_UNREACHABLE,
        "severity": "warning",
        "threshold_days": None,
        "description": (
            "Fires when a monitored endpoint can't be probed (TCP refused / "
            "TLS handshake failed / DNS) for a couple of consecutive cycles. "
            "Auto-resolves on the next successful probe."
        ),
    },
    {
        "name": "TLS cert changed",
        "rule_type": RULE_TYPE_TLS_CERT_CHANGED,
        "severity": "info",
        "threshold_days": None,
        "description": (
            "Fires once when a monitored endpoint's certificate fingerprint "
            "changes unexpectedly (legitimate on renewal, suspicious "
            "otherwise). Auto-resolves after the transition window."
        ),
    },
    {
        "name": "TLS cert issuer changed",
        "rule_type": RULE_TYPE_TLS_CERT_ISSUER_CHANGED,
        "severity": "warning",
        "threshold_days": None,
        "description": (
            "Fires once when a monitored endpoint's certificate comes back "
            "from a DIFFERENT issuing CA — cert-rotation deviation (e.g. a "
            "normally-Let's-Encrypt cert suddenly issued by another CA), a "
            "higher-signal subset of 'cert changed'. Auto-resolves after the "
            "transition window."
        ),
    },
]


async def seed_tls_cert_alert_rules() -> None:
    """Seed the four ``tls_cert_*`` rules (issue #118), DISABLED by default.

    Opt-in like the other monitoring signals — seeding them surfaces their
    existence in the Alerts UI without firing on installs that never add a
    probe target. Keyed on ``rule_type`` (one per type); an operator who
    enables / renames one is never overridden.
    """
    from app.db import AsyncSessionLocal  # noqa: PLC0415
    from app.models.alerts import AlertRule  # noqa: PLC0415

    async with AsyncSessionLocal() as session:
        for seed in _TLS_CERT_RULE_SEEDS:
            existing = await session.scalar(
                select(AlertRule).where(AlertRule.rule_type == seed["rule_type"])
            )
            if existing is not None:
                continue
            session.add(
                AlertRule(
                    name=seed["name"],
                    description=seed["description"],
                    rule_type=seed["rule_type"],
                    severity=seed["severity"],
                    threshold_days=seed["threshold_days"],
                    enabled=False,
                    notify_syslog=True,
                    notify_webhook=True,
                    notify_smtp=False,
                )
            )
        await session.commit()


async def seed_ct_watch_alert_rule() -> None:
    """Seed the ``ct_unexpected_certificate`` rule (#4735), DISABLED.

    Off until the operator both turns the CT watch module on and enables the
    rule; keyed on ``rule_type`` so a rename or enable is never overridden.
    """
    from app.db import AsyncSessionLocal  # noqa: PLC0415
    from app.models.alerts import AlertRule  # noqa: PLC0415

    async with AsyncSessionLocal() as session:
        existing = await session.scalar(
            select(AlertRule).where(AlertRule.rule_type == RULE_TYPE_CT_UNEXPECTED_CERT)
        )
        if existing is not None:
            return
        session.add(
            AlertRule(
                name="Unexpected certificate in Certificate Transparency logs",
                description=(
                    "Fires once for each certificate newly logged to Certificate "
                    "Transparency for a watched domain whose issuer is not on the CT "
                    "watch allow-list (an issued-but-never-deployed certificate the "
                    "endpoint probe cannot see). The first lookup of a domain records "
                    "history silently. Events stay open until acknowledged."
                ),
                rule_type=RULE_TYPE_CT_UNEXPECTED_CERT,
                severity="warning",
                enabled=False,
                notify_syslog=True,
                notify_webhook=True,
                notify_smtp=False,
            )
        )
        await session.commit()


async def _matching_ip_blocklisted_subjects(
    db: AsyncSession, rule: AlertRule
) -> list[tuple[str, str, str]]:
    """Public-facing IPs currently listed on ≥1 enabled DNSBL (#528).

    Recurring-condition rule — one subject per listed IP. The shared
    open/resolve loop opens an event on first listing and auto-resolves it
    when the IP drops out of this set (the sweep flips ``listed=False``).
    ``subject_id`` is the IP so the latch survives list churn: the IP stays
    a subject as long as ANY enabled list has it.
    """
    from app.models.dnsbl import DNSBLList, DNSBLListing  # noqa: PLC0415

    rows = (
        await db.execute(
            select(DNSBLListing, DNSBLList.name)
            .join(DNSBLList, DNSBLList.id == DNSBLListing.list_id)
            .where(DNSBLListing.listed.is_(True), DNSBLList.enabled.is_(True))
        )
    ).all()
    by_ip: dict[str, list[str]] = {}
    for listing, list_name in rows:
        by_ip.setdefault(str(listing.ip), []).append(list_name)

    out: list[tuple[str, str, str]] = []
    for ip, list_names in sorted(by_ip.items()):
        names = ", ".join(sorted(list_names))
        msg = (
            f"IP {ip} is listed on {len(list_names)} DNS blocklist(s): {names}. "
            "Mail deliverability / reputation may be affected."
        )
        out.append((ip, ip, msg))
    return out


async def seed_ip_blocklisted_alert_rule() -> None:
    """Seed the ``ip_blocklisted`` rule (#528), DISABLED by default.

    Opt-in like the other monitoring signals — surfaces the rule in the
    Alerts UI without firing on installs that never enable the DNSBL sweep.
    Keyed on ``rule_type``; an operator who enables / renames it is never
    overridden.
    """
    from app.db import AsyncSessionLocal  # noqa: PLC0415
    from app.models.alerts import AlertRule  # noqa: PLC0415

    async with AsyncSessionLocal() as session:
        existing = await session.scalar(
            select(AlertRule).where(AlertRule.rule_type == RULE_TYPE_IP_BLOCKLISTED)
        )
        if existing is not None:
            return
        session.add(
            AlertRule(
                name="IP on DNS blocklist",
                description=(
                    "Fires when a public-facing IP (public IPAM address, "
                    "internet-facing subnet, NAT/PAT egress, or operator-pinned) "
                    "is found on one or more enabled DNS blocklists (Spamhaus, "
                    "Barracuda, SpamCop, SORBS, …). Auto-resolves when the daily "
                    "sweep finds the IP delisted. Requires the DNSBL sweep enabled."
                ),
                rule_type=RULE_TYPE_IP_BLOCKLISTED,
                severity="warning",
                enabled=False,
                notify_syslog=True,
                notify_webhook=True,
                notify_smtp=False,
            )
        )
        await session.commit()


async def seed_restore_drill_failed_alert_rule() -> None:
    """Seed the ``restore_drill_failed`` rule (#702), ENABLED by default.

    The odd one out among the seeds: enabled rather than opt-in. The
    matcher only considers enabled targets with drills scheduled, so
    the rule is silent on every install that doesn't use the feature —
    and an operator who went to the trouble of scheduling drills wants
    to hear the answer. Keyed on ``rule_type``; an operator who disables
    or renames it is never overridden.
    """
    from app.db import AsyncSessionLocal  # noqa: PLC0415
    from app.models.alerts import AlertRule  # noqa: PLC0415

    async with AsyncSessionLocal() as session:
        existing = await session.scalar(
            select(AlertRule).where(AlertRule.rule_type == RULE_TYPE_RESTORE_DRILL_FAILED)
        )
        if existing is not None:
            return
        session.add(
            AlertRule(
                name="Backup restore drill failed",
                description=(
                    "Fires when a restore-verification drill replays a backup "
                    "target's newest archive into a scratch database and an "
                    "assertion does not hold — the archive is not restorable. "
                    "Drills that could not run at all (destination unreachable) "
                    "are NOT covered; those are infrastructure faults, not "
                    "findings about the backup. Auto-resolves when the target's "
                    "next drill passes."
                ),
                rule_type=RULE_TYPE_RESTORE_DRILL_FAILED,
                severity="critical",
                enabled=True,
                notify_syslog=True,
                notify_webhook=True,
                notify_smtp=False,
            )
        )
        await session.commit()


_BACKUP_RULE_SEEDS: tuple[dict[str, Any], ...] = (
    {
        "rule_type": RULE_TYPE_BACKUP_FAILED,
        "name": "Scheduled backup failed",
        "description": (
            "Fires when the last run of an enabled, scheduled backup target "
            "failed. Subject is the target. Auto-resolves when its next run "
            "succeeds. Manual-only and disabled targets are not watched."
        ),
        "severity": "warning",
        "threshold_percent": None,
    },
    {
        "rule_type": RULE_TYPE_BACKUP_STALE,
        "name": "Scheduled backup stale",
        "description": (
            "Fires when an enabled, scheduled backup target has had no "
            "successful run within N scheduled runs plus one hour (N = "
            "threshold_percent, used as a count). Catches backups that "
            "stopped running at all: worker or beat down, or a run left "
            "in progress by a dead process. Auto-resolves on the next "
            "successful run."
        ),
        "severity": "critical",
        "threshold_percent": 2,
    },
)


async def seed_backup_alert_rules() -> None:
    """Seed ``backup_failed`` + ``backup_stale`` (#1262), ENABLED.

    Enabled for the same reason as ``restore_drill_failed``: both rules
    only watch enabled targets with a schedule, so they are silent on an
    install that has none, and an operator who scheduled a backup wants
    to know when it stops working. Keyed on ``rule_type``; an operator who
    disables, renames or re-thresholds one is never overridden.
    """
    from app.db import AsyncSessionLocal  # noqa: PLC0415
    from app.models.alerts import AlertRule  # noqa: PLC0415

    async with AsyncSessionLocal() as session:
        added = False
        for seed in _BACKUP_RULE_SEEDS:
            existing = await session.scalar(
                select(AlertRule).where(AlertRule.rule_type == seed["rule_type"])
            )
            if existing is not None:
                continue
            session.add(
                AlertRule(
                    name=seed["name"],
                    description=seed["description"],
                    rule_type=seed["rule_type"],
                    severity=seed["severity"],
                    threshold_percent=seed["threshold_percent"],
                    enabled=True,
                    notify_syslog=True,
                    notify_webhook=True,
                    notify_smtp=False,
                )
            )
            added = True
        if added:
            await session.commit()


async def seed_change_request_pending_alert_rule() -> None:
    """Seed ``change_request_pending`` (#717), ENABLED.

    Enabled because it can only match while ``governance.approvals`` is on and
    a request is actually waiting; on every other install it matches nothing.
    Keyed on ``rule_type``; an operator who disables or renames it is never
    overridden.
    """
    from app.db import AsyncSessionLocal  # noqa: PLC0415
    from app.models.alerts import AlertRule  # noqa: PLC0415

    async with AsyncSessionLocal() as session:
        existing = await session.scalar(
            select(AlertRule).where(AlertRule.rule_type == RULE_TYPE_CHANGE_REQUEST_PENDING)
        )
        if existing is not None:
            return
        session.add(
            AlertRule(
                name="Change request awaiting approval",
                description=(
                    "Fires when a change request is waiting for a second person "
                    "to approve it (two-person approval, governance.approvals). "
                    "Subject is the request; auto-resolves when it is approved, "
                    "rejected, cancelled or expires."
                ),
                rule_type=RULE_TYPE_CHANGE_REQUEST_PENDING,
                severity="info",
                enabled=True,
                notify_syslog=True,
                notify_webhook=True,
                notify_smtp=True,
            )
        )
        await session.commit()


async def seed_dns_tunneling_alert_rule() -> None:
    """Seed the ``dns_tunneling_suspected`` rule (#699), ENABLED.

    Enabled is safe here despite the severity: the matcher reads
    ``dns_client_window``, which only has rows when the default-off
    ``security.dns_threat`` module is on AND a DNS group has query
    logging enabled. On an install that hasn't opted into either, the
    rule matches nothing and costs one indexed query per tick. An
    operator who turned both on wants to hear the answer.

    Keyed on ``rule_type``; an operator who disables, renames or
    re-thresholds it is never overridden.
    """
    from app.db import AsyncSessionLocal  # noqa: PLC0415
    from app.models.alerts import AlertRule  # noqa: PLC0415

    async with AsyncSessionLocal() as session:
        existing = await session.scalar(
            select(AlertRule).where(AlertRule.rule_type == RULE_TYPE_DNS_TUNNELING)
        )
        if existing is not None:
            return
        session.add(
            AlertRule(
                name="DNS tunneling suspected",
                description=(
                    "Fires when a client's DNS behaviour scores above the tunneling "
                    "threshold — long high-entropy labels, many unique subdomains "
                    "under one parent domain, and payload-bearing qtypes, sustained "
                    "over an hour. This is the shape of iodine / dnscat2-style "
                    "exfiltration, which firewalls do not inspect. Subject is the "
                    "client IP; auto-resolves when recent windows fall back below "
                    "the threshold. Requires the security.dns_threat module and "
                    "query logging on a DNS server group."
                ),
                rule_type=RULE_TYPE_DNS_TUNNELING,
                severity="critical",
                enabled=True,
                notify_syslog=True,
                notify_webhook=True,
                notify_smtp=False,
            )
        )
        await session.commit()


async def seed_dns_beaconing_alert_rule() -> None:
    """Seed ``dns_beaconing_suspected`` (#699), DISABLED by default.

    The opposite call from the tunneling rule, and deliberately so. A
    health check every 30 s is beaconing by any timing measure and
    scores ~100, so on a typical network this fires on the operator's
    own monitoring the moment it is armed. It becomes genuinely useful
    once they have muted their known pollers — which is what the mute
    workflow is for — but shipping it pre-armed would train people to
    ignore it, and an ignored detector is worse than none.
    """
    from app.db import AsyncSessionLocal  # noqa: PLC0415
    from app.models.alerts import AlertRule  # noqa: PLC0415

    async with AsyncSessionLocal() as session:
        existing = await session.scalar(
            select(AlertRule).where(AlertRule.rule_type == RULE_TYPE_DNS_BEACONING)
        )
        if existing is not None:
            return
        session.add(
            AlertRule(
                name="DNS beaconing suspected",
                description=(
                    "Fires when a client queries one name on a metronomic "
                    "cadence — the rhythm of a C2 callback. Disabled by "
                    "default: legitimate pollers (monitoring agents, health "
                    "checks, update checkers) are indistinguishable from a "
                    "beacon by timing alone and score just as high. Enable "
                    "after muting your known pollers from the DNS Threat tab. "
                    "Requires the security.dns_threat module and query logging."
                ),
                rule_type=RULE_TYPE_DNS_BEACONING,
                severity="warning",
                enabled=False,
                notify_syslog=True,
                notify_webhook=True,
                notify_smtp=False,
            )
        )
        await session.commit()


async def seed_dns_dga_alert_rule() -> None:
    """Seed ``dns_dga_suspected`` (#699), DISABLED by default.

    Disabled for a reason specific to this detection rather than
    beaconing's. The issue specified scoring NXDOMAIN-heavy clients;
    the BIND9 query log carries no rcode, so the score rests on name
    plausibility alone. That is a weaker basis than tunneling's four
    independent signals, and hashed-CDN buckets, shortlink services and
    any brand that bought a consonant cluster all share the shape. It
    wants an operator who has looked at their own baseline on the DNS
    Threat tab first — which is exactly what leaving it disarmed
    encourages.
    """
    from app.db import AsyncSessionLocal  # noqa: PLC0415
    from app.models.alerts import AlertRule  # noqa: PLC0415

    async with AsyncSessionLocal() as session:
        existing = await session.scalar(
            select(AlertRule).where(AlertRule.rule_type == RULE_TYPE_DNS_DGA)
        )
        if existing is not None:
            return
        session.add(
            AlertRule(
                name="DNS DGA suspected",
                description=(
                    "Fires when a client queries a crop of "
                    "algorithmically-generated domain names — how malware "
                    "finds its command-and-control server. Disabled by "
                    "default: scoring is on name plausibility alone (the "
                    "BIND9 query log carries no rcode, so there is no "
                    "NXDOMAIN prior), and hashed-CDN and shortlink traffic "
                    "shares the shape. Review your baseline on the DNS "
                    "Threat tab before enabling. Requires the "
                    "security.dns_threat module and query logging."
                ),
                rule_type=RULE_TYPE_DNS_DGA,
                severity="warning",
                enabled=False,
                notify_syslog=True,
                notify_webhook=True,
                notify_smtp=False,
            )
        )
        await session.commit()


# #1068 — rules that are meaningless without their subsystem. Checked once
# per pass in ``evaluate_all`` rather than inside 50 evaluators.
#
# Mostly this saves work rather than changing outcomes: disabling
# ``core.dhcp`` is refused while any DHCP server or scope exists, so by the
# time the module is off these evaluators have no rows to match anyway.
# Making it explicit keeps a disabled subsystem from running queries on
# every 60 s tick, and says in one place which rules belong to what.
#
# ``rogue_dhcp`` is deliberately NOT listed either, and it is the one
# entry where that needed arguing. Its subject rows keep arriving —
# ``/dhcp/agents/dhcp-offers`` is on the ungated agent router — and the
# rule matters MOST to an install that does not run DHCP, where any
# server answering DHCP is by definition unauthorised. The drill-down
# page does 404 with the module off, which is the cost; an alert whose
# message names the offending IP and MAC is still far better than
# silence. Revisit if the responders surface is ever lifted out of the
# gated router.
#
# Rule types that are deliberately NOT keyed to a feature module are listed in
# ``_MODULE_EXEMPT_RULE_TYPES`` below, each group with its reason, and
# ``test_alert_rule_type_modules_5360`` fails when a rule type is in neither
# place (#5360). The three ``dns_*_suspected`` rules and ``rogue_ra`` are keyed
# to their own modules, which in turn require the core module — so they
# resolve off either way.
_RULE_TYPE_MODULE: dict[str, str] = {
    RULE_TYPE_DHCP_POOL_EXHAUSTION: "core.dhcp",
    RULE_TYPE_DHCP_PACKETS_DROPPED: "core.dhcp",
    RULE_TYPE_DHCP_DISCOVER_FLOOD: "core.dhcp",
    RULE_TYPE_DHCP_SCOPE_UNCOORDINATED: "core.dhcp",
    RULE_TYPE_DHCP_RELAY_VIP_DIRECT_SOCKET: "core.dhcp",
    RULE_TYPE_DNSSEC_MULTI_SIGNER: "core.dns",
    RULE_TYPE_DNS_BLOCKLIST_FEED_STALE: "core.dns",
    RULE_TYPE_DNS_POOL_HEALTH_STALE: "core.dns",
    RULE_TYPE_DNS_SECONDARY_TRANSFER_FAILED: "core.dns",
    RULE_TYPE_DNS_SECONDARY_ZONE_STALE: "core.dns",
    RULE_TYPE_DNS_TRANSFER_REFUSED: "core.dns",
    RULE_TYPE_DNS_TRANSFER_UNEXPECTED_CLIENT: "core.dns",
    RULE_TYPE_DNS_DELEGATION_UNHEALTHY: "core.dns",
    RULE_TYPE_VOICE_LEASE_COUNT_BELOW: "core.dhcp",
    RULE_TYPE_STALE_RESERVATION: "core.dhcp",
    RULE_TYPE_UNKNOWN_MAC_IN_STATIC_RANGE: "core.dhcp",
    RULE_TYPE_ROGUE_RA: "ipv6.router_advertisements",
    RULE_TYPE_DNS_NXDOMAIN_SPIKE: "core.dns",
    RULE_TYPE_DNS_QUERY_RATE_SPIKE: "core.dns",
    RULE_TYPE_DNS_RATE_LIMIT_DROPPING: "core.dns",
    RULE_TYPE_DNS_TUNNELING: "security.dns_threat",
    RULE_TYPE_DNS_BEACONING: "security.dns_threat",
    RULE_TYPE_DNS_DGA: "security.dns_threat",
    # #5360 — the rest of the feature-owned rule types. Each is the rule type
    # of a module whose scheduled jobs the same toggle already stops, so its
    # stored rows would otherwise keep ageing into the rule's threshold.
    RULE_TYPE_TLS_CERT_EXPIRING: "security.tls_certs",
    RULE_TYPE_TLS_CERT_CHAIN_INVALID: "security.tls_certs",
    RULE_TYPE_TLS_CERT_UNREACHABLE: "security.tls_certs",
    RULE_TYPE_TLS_CERT_CHANGED: "security.tls_certs",
    RULE_TYPE_TLS_CERT_ISSUER_CHANGED: "security.tls_certs",
    # #4735 — opened by the CT watch engine, whose beat task the module gates.
    RULE_TYPE_CT_UNEXPECTED_CERT: "security.ct_watch",
    # #717 — raised only by the change-request lifecycle the approvals module owns.
    RULE_TYPE_CHANGE_REQUEST_PENDING: "governance.approvals",
    RULE_TYPE_CIRCUIT_TERM_EXPIRING: "network.circuit",
    RULE_TYPE_CIRCUIT_STATUS_CHANGED: "network.circuit",
    RULE_TYPE_SERVICE_TERM_EXPIRING: "network.service",
    RULE_TYPE_SERVICE_RESOURCE_ORPHANED: "network.service",
    RULE_TYPE_ASN_HOLDER_DRIFT: "network.asn",
    RULE_TYPE_ASN_WHOIS_UNREACHABLE: "network.asn",
    RULE_TYPE_RPKI_ROA_EXPIRING: "network.asn",
    RULE_TYPE_RPKI_ROA_EXPIRED: "network.asn",
    RULE_TYPE_BGP_PREFIX_HIJACK: "network.asn",
    RULE_TYPE_BGP_MORE_SPECIFIC: "network.asn",
    RULE_TYPE_BGP_LG_SESSION_DOWN: "network.looking_glass",
    RULE_TYPE_BGP_LG_RPKI_INVALID_ROUTE: "network.looking_glass",
    RULE_TYPE_BGP_LG_UNEXPECTED_ORIGIN: "network.looking_glass",
    RULE_TYPE_BGP_LG_MORE_SPECIFIC: "network.looking_glass",
    RULE_TYPE_BGP_LG_ROUTE_FLAP: "network.looking_glass",
    RULE_TYPE_BGP_LG_MISSING_ADVERTISEMENT: "network.looking_glass",
    RULE_TYPE_DOMAIN_EXPIRING: "network.domains",
    RULE_TYPE_DOMAIN_NS_DRIFT: "network.domains",
    RULE_TYPE_DOMAIN_REGISTRAR_CHANGED: "network.domains",
    RULE_TYPE_DOMAIN_DNSSEC_CHANGED: "network.domains",
    RULE_TYPE_WOL_WAKE_FAILED: "tools.wake_scheduler",
    RULE_TYPE_NEW_MAC_SEEN: "security.new_device_watch",
    RULE_TYPE_IP_BLOCKLISTED: "security.dnsbl",
}

# Rule types with no feature module of their own, so a module toggle never
# stops them. Every ``RULE_TYPES`` member is in ``_RULE_TYPE_MODULE`` or here
# (guard test, #5360); a new rule type has to make that choice.
_MODULE_EXEMPT_RULE_TYPES: frozenset[str] = frozenset(
    {
        # ``rogue_dhcp`` matters MOST to an install that does not run DHCP:
        # its rows arrive on the ungated agent router, and any server
        # answering DHCP there is unauthorised. Alerting beats silence even
        # though the drill-down page 404s with the module off.
        RULE_TYPE_ROGUE_DHCP,
        # One rule spanning dns_server, dhcp_server AND looking_glass_collector,
        # so no single module owns it.
        RULE_TYPE_SERVER_UNREACHABLE,
        # CoreDNS inside k3s, nothing to do with the DNS subsystem we serve.
        RULE_TYPE_CLUSTER_DNS_DEGRADED,
        # Core IPAM / platform rules: no togglable module owns them.
        RULE_TYPE_SUBNET_UTILIZATION,
        RULE_TYPE_SUBNET_CAPACITY_FORECAST,
        RULE_TYPE_SUBNET_HOLD_EXPIRING,
        RULE_TYPE_STALE_IP_COUNT,
        RULE_TYPE_IP_FREE_BUT_RESPONDING,
        RULE_TYPE_DECOM_EXPIRING,
        RULE_TYPE_COMPLIANCE_CHANGE,
        # Platform health: control plane, appliance, backups, agents, secrets.
        RULE_TYPE_AUDIT_CHAIN_BROKEN,
        RULE_TYPE_SCHEMA_BEHIND_HEAD,
        RULE_TYPE_ACME_MANUAL_RENEWAL,
        RULE_TYPE_K3S_API_CERT_EXPIRING,
        RULE_TYPE_SECRET_EXPIRING,  # filters Tailscale tokens itself
        # Reads the separate enforcement switch, not the module.
        RULE_TYPE_FIREWALL_APPLY_STALLED,
        RULE_TYPE_AGENT_CONFIG_REJECTED,
        RULE_TYPE_AGENT_SPOOL_TRIMMED,
        RULE_TYPE_AGENT_VERSION_SKEW,  # spans DNS and DHCP
        RULE_TYPE_DNS_MEMORY_PRESSURE,
        RULE_TYPE_AGENT_DAEMON_DEGRADED,
        RULE_TYPE_AGENT_BUNDLE_RENDER_FAILED,
        RULE_TYPE_DNS_RECORD_OP_FAILED,
        RULE_TYPE_DNS_AGENT_DUPLICATE_INSTANCE,
        RULE_TYPE_DHCP_AGENT_DUPLICATE_INSTANCE,
        RULE_TYPE_LOG_FORWARD_DROPPING,
        RULE_TYPE_NODE_PRESSURE,
        RULE_TYPE_APPLIANCE_STORAGE_DEGRADED,
        RULE_TYPE_APPLIANCE_DISK_USAGE,
        RULE_TYPE_APPLIANCE_DISK_SMART_FAILING,
        RULE_TYPE_APPLIANCE_DISK_WEAR_HIGH,
        RULE_TYPE_APPLIANCE_HEARTBEAT_STALE,
        RULE_TYPE_POSTGRES_INSTANCE_UNHEALTHY,
        RULE_TYPE_RESTORE_DRILL_FAILED,
        RULE_TYPE_BACKUP_FAILED,
        RULE_TYPE_BACKUP_STALE,
    }
)


# #2261 — ``pg_try_advisory_xact_lock`` key serialising evaluator passes
# across beat ticks, autoretries, worker replicas and the API's "evaluate
# now". Transaction-scoped, so a killed pass cannot strand it.
_EVALUATE_LOCK_KEY = 0x53504D414C52  # "SPMALR"


def rule_type_module(rule_type: str) -> str | None:
    """The feature module a rule type is gated on, or None when un-gated."""
    return _RULE_TYPE_MODULE.get(rule_type)


def _marking_thresholds(
    fn: Callable[[AsyncSession], Awaitable[dict[str, int]]],
) -> Callable[[AsyncSession], Awaitable[dict[str, int]]]:
    """Run an evaluation pass with ``_thr`` marking on (#3233)."""

    @functools.wraps(fn)
    async def wrapper(db: AsyncSession) -> dict[str, int]:
        token = _MARK_THRESHOLDS.set(True)
        try:
            return await fn(db)
        finally:
            _MARK_THRESHOLDS.reset(token)

    return wrapper


@_marking_thresholds
async def evaluate_all(db: AsyncSession) -> dict[str, int]:
    """Evaluate every enabled rule; open / resolve events as needed.

    Returns a summary dict for the scheduled-task audit row: opened,
    resolved, delivered_syslog, delivered_webhook. Per-rule failures are
    logged but don't abort the pass — one broken rule shouldn't silence
    the rest.

    #2261 — three properties make a pass safe to fail, retry and overlap:

    * Each rule runs in its own SAVEPOINT. A matcher that raises a DB error
      (or hits ``command_timeout``) rolls back only its own rule; without the
      savepoint the PostgreSQL transaction was aborted, every later rule
      failed too, and the final commit discarded the whole pass.
    * Nothing is delivered until the events are committed (see
      :func:`deliver_deferred`). A pass that fails before its commit has sent
      nothing, so Celery's autoretry cannot re-page; a pass that fails after
      it left the events stored and open, so the retry finds them and does not
      re-open them.
    * Passes are serialised by a transaction-scoped advisory lock. A pass that
      cannot take it returns immediately with zero counts — the pass holding
      it is doing the same work. The lock ends at the commit, before delivery,
      which is safe: by then the events are stored, so a pass starting during
      delivery sees them as already open.
    """
    # #5941 — the clock of ``agent_version_skew``. Its own savepoint, as each
    # rule has: a failure here must not stop the rules. Committed on its own,
    # because the stamped rows are the ones agents' heartbeats update, and after
    # an upgrade that is the whole fleet at once. Before the lock below, which a
    # commit would release: two passes may stamp at once, but not evaluate.
    try:
        async with db.begin_nested():
            await stamp_version_skew(db, datetime.now(UTC))
    except Exception as exc:  # noqa: BLE001
        logger.warning("alert_version_skew_stamp_failed", error=str(exc))
    await db.commit()

    got_lock = (
        await db.execute(text("SELECT pg_try_advisory_xact_lock(:k)"), {"k": _EVALUATE_LOCK_KEY})
    ).scalar()
    if not got_lock:
        logger.info("alert_evaluate_skipped_locked")
        return {
            "opened": 0,
            "resolved": 0,
            "delivered_syslog": 0,
            "delivered_webhook": 0,
            "delivered_smtp": 0,
        }

    settings = await db.get(PlatformSettings, 1)
    targets = await audit_forward._load_targets()  # noqa: SLF001

    # Alerts have their own enabled toggle per rule; we still rely on
    # audit-forward's target table for actual delivery. With no targets
    # configured the event is recorded but goes nowhere — still visible
    # in the /alerts UI.
    now = datetime.now(UTC)

    opened = 0
    resolved = 0
    delivered_syslog = 0
    delivered_webhook = 0
    delivered_smtp = 0

    res = await db.execute(select(AlertRule).where(AlertRule.enabled.is_(True)))
    rules = list(res.scalars().all())
    # #1068 — resolved once per pass, not per rule (it is a cached read, but
    # the loop can be long and the answer cannot change mid-pass).
    enabled_modules = await feature_modules.get_enabled_modules(db)
    # Deliveries queued by rules whose savepoint was released. A rule that
    # failed drops its queue: its events were rolled back with it.
    pending: list[tuple[AlertRule, AlertEvent]] = []
    for rule in rules:
        # #2261 — one SAVEPOINT and one delivery queue per rule. Managed by
        # hand rather than with ``async with`` because the dispatch below
        # ``continue``s out of several branches; the ``finally`` sees every
        # exit, a clean one included.
        rule_failed = False
        counts_before = (opened, resolved, delivered_syslog, delivered_webhook, delivered_smtp)
        rule_queue: list[tuple[AlertRule, AlertEvent]] = []
        # Read before the savepoint, for the failure logs: a flush that fails
        # rolls the savepoint back and expires whatever it touched, the rule
        # included, and an expired attribute cannot be lazy-loaded while the
        # session still needs that rollback.
        rule_ref, rule_type = str(rule.id), rule.rule_type
        queue_token = _DEFERRED_DELIVERIES.set(rule_queue)
        savepoint = await db.begin_nested()
        try:
            # Each match tuple is (subject_id, display, message,
            # severity_override). Threshold-style rules pass
            # severity_override=None so the rule's own severity
            # applies; ``domain_expiring`` overrides per-row based on
            # how close the actual expiry is. The rule's severity is
            # always the floor (``_event_severity``, #4883).
            matches: list[tuple[str, str, str, str | None]] = []
            subject_type = ""

            required = _RULE_TYPE_MODULE.get(rule.rule_type)
            module_off = required is not None and required not in enabled_modules

            if module_off:
                # #1068 — deliberately NOT ``continue``. Falling through with
                # an empty match set lets the common open/resolve logic below
                # close whatever this rule still has open. A ``continue`` here
                # skips that too, so a DHCP pool-exhaustion event that was
                # firing when the operator switched DHCP off would stay open
                # forever, with no evaluator left that could ever close it —
                # a permanently red dashboard for a subsystem that is gone.
                # ``subject_type`` stays unused: it is only read inside the
                # match loop, which does not run.
                pass
            elif rule.rule_type == RULE_TYPE_SUBNET_UTILIZATION:
                base = await _matching_subnet_subjects(db, rule, settings)
                matches = [(sid, disp, msg, None) for sid, disp, msg in base]
                subject_type = "subnet"
            elif rule.rule_type == RULE_TYPE_VOICE_LEASE_COUNT_BELOW:
                base = await _matching_voice_lease_count_below_subjects(db, rule)
                matches = [(sid, disp, msg, None) for sid, disp, msg in base]
                subject_type = "subnet"
            elif rule.rule_type == RULE_TYPE_STALE_IP_COUNT:
                base = await _matching_stale_ip_count_subjects(db, rule)
                matches = [(sid, disp, msg, None) for sid, disp, msg in base]
                subject_type = "subnet"
            elif rule.rule_type == RULE_TYPE_DHCP_POOL_EXHAUSTION:
                base = await _matching_dhcp_pool_exhaustion_subjects(db, rule)
                matches = [(sid, disp, msg, None) for sid, disp, msg in base]
                subject_type = "dhcp_pool"
            elif rule.rule_type == RULE_TYPE_DNS_NXDOMAIN_SPIKE:
                base = await _matching_dns_nxdomain_spike_subjects(db, rule)
                matches = [(sid, disp, msg, None) for sid, disp, msg in base]
                subject_type = "dns_server"
            elif rule.rule_type == RULE_TYPE_DNS_QUERY_RATE_SPIKE:
                base = await _matching_dns_query_rate_spike_subjects(db, rule)
                matches = [(sid, disp, msg, None) for sid, disp, msg in base]
                subject_type = "dns_server"
            elif rule.rule_type == RULE_TYPE_DHCP_PACKETS_DROPPED:
                base = await _matching_dhcp_packets_dropped_subjects(db, rule)
                matches = [(sid, disp, msg, None) for sid, disp, msg in base]
                subject_type = "dhcp_server"
            elif rule.rule_type == RULE_TYPE_DHCP_DISCOVER_FLOOD:
                base = await _matching_dhcp_discover_flood_subjects(db, rule)
                matches = [(sid, disp, msg, None) for sid, disp, msg in base]
                subject_type = "dhcp_discover_source"
            elif rule.rule_type == RULE_TYPE_DNS_RATE_LIMIT_DROPPING:
                base = await _matching_dns_rate_limit_dropping_subjects(db, rule)
                matches = [(sid, disp, msg, None) for sid, disp, msg in base]
                subject_type = "dns_server"
            elif rule.rule_type == RULE_TYPE_IP_FREE_BUT_RESPONDING:
                base = await _matching_ip_free_but_responding_subjects(db, rule)
                matches = [(sid, disp, msg, None) for sid, disp, msg in base]
                subject_type = "ip_address"
            elif rule.rule_type == RULE_TYPE_STALE_RESERVATION:
                base = await _matching_stale_reservation_subjects(db, rule)
                matches = [(sid, disp, msg, None) for sid, disp, msg in base]
                subject_type = "ip_address"
            elif rule.rule_type == RULE_TYPE_UNKNOWN_MAC_IN_STATIC_RANGE:
                base = await _matching_unknown_mac_in_static_range_subjects(db, rule)
                matches = [(sid, disp, msg, None) for sid, disp, msg in base]
                subject_type = "ip_address"
            elif rule.rule_type == RULE_TYPE_ROGUE_DHCP:
                base = await _matching_rogue_dhcp_subjects(db, rule)
                matches = [(sid, disp, msg, None) for sid, disp, msg in base]
                subject_type = "dhcp_responder"
            elif rule.rule_type == RULE_TYPE_ROGUE_RA:
                base = await _matching_rogue_ra_subjects(db, rule)
                matches = [(sid, disp, msg, None) for sid, disp, msg in base]
                subject_type = "ra_router"
            elif rule.rule_type == RULE_TYPE_WOL_WAKE_FAILED:
                base = await _matching_wol_wake_failed_subjects(db, rule)
                matches = [(sid, disp, msg, None) for sid, disp, msg in base]
                subject_type = "wol_schedule"
            elif rule.rule_type == RULE_TYPE_RESTORE_DRILL_FAILED:
                base = await _matching_restore_drill_failed_subjects(db, rule)
                matches = [(sid, disp, msg, None) for sid, disp, msg in base]
                subject_type = "backup_target"
            elif rule.rule_type == RULE_TYPE_BACKUP_FAILED:
                matches = await _matching_backup_failed_subjects(db, rule, now)
                subject_type = "backup_target"
            elif rule.rule_type == RULE_TYPE_BACKUP_STALE:
                matches = await _matching_backup_stale_subjects(db, rule, now)
                subject_type = "backup_target"
            elif rule.rule_type == RULE_TYPE_CHANGE_REQUEST_PENDING:
                base = await _matching_change_request_pending_subjects(db, rule)
                matches = [(sid, disp, msg, None) for sid, disp, msg in base]
                subject_type = "change_request"
            elif rule.rule_type == RULE_TYPE_DNS_TUNNELING:
                base = await _matching_dns_tunneling_subjects(db, rule)
                matches = [(sid, disp, msg, None) for sid, disp, msg in base]
                subject_type = "dns_client"
            elif rule.rule_type == RULE_TYPE_DNS_BEACONING:
                base = await _matching_dns_beaconing_subjects(db, rule)
                matches = [(sid, disp, msg, None) for sid, disp, msg in base]
                subject_type = "dns_client"
            elif rule.rule_type == RULE_TYPE_DNS_DGA:
                base = await _matching_dns_dga_subjects(db, rule)
                matches = [(sid, disp, msg, None) for sid, disp, msg in base]
                subject_type = "dns_client"
            elif rule.rule_type == RULE_TYPE_NEW_MAC_SEEN:
                base = await _matching_new_mac_seen_subjects(db, rule)
                matches = [(sid, disp, msg, None) for sid, disp, msg in base]
                subject_type = "ip_mac_observation"
            elif rule.rule_type == RULE_TYPE_SERVER_UNREACHABLE:
                base = await _matching_server_subjects(db, rule)
                matches = [(sid, disp, msg, None) for sid, disp, msg in base]
                subject_type = "server"
            elif rule.rule_type == RULE_TYPE_ASN_HOLDER_DRIFT:
                matches = await _matching_asn_drift_subjects(db, rule)
                subject_type = "asn"
            elif rule.rule_type == RULE_TYPE_ASN_WHOIS_UNREACHABLE:
                matches = await _matching_asn_unreachable_subjects(db, rule)
                subject_type = "asn"
            elif rule.rule_type == RULE_TYPE_RPKI_ROA_EXPIRING:
                matches = await _matching_rpki_roa_expiring_subjects(db, rule)
                subject_type = "rpki_roa"
            elif rule.rule_type == RULE_TYPE_RPKI_ROA_EXPIRED:
                matches = await _matching_rpki_roa_expired_subjects(db, rule)
                subject_type = "rpki_roa"
            elif rule.rule_type == RULE_TYPE_BGP_PREFIX_HIJACK:
                matches = await _matching_bgp_hijack_subjects(db, rule, "prefix_hijack")
                subject_type = "bgp_hijack"
            elif rule.rule_type == RULE_TYPE_BGP_MORE_SPECIFIC:
                matches = await _matching_bgp_hijack_subjects(db, rule, "more_specific")
                subject_type = "bgp_hijack"
            elif rule.rule_type == RULE_TYPE_BGP_LG_SESSION_DOWN:
                base = await _matching_bgp_lg_session_down_subjects(db, rule, now)
                matches = [(sid, disp, msg, None) for sid, disp, msg in base]
                subject_type = "bgp_lg_peer"
            elif rule.rule_type == RULE_TYPE_BGP_LG_RPKI_INVALID_ROUTE:
                matches = await _matching_bgp_lg_rpki_invalid_route_subjects(db, rule)
                subject_type = "bgp_lg_route"
            elif rule.rule_type == RULE_TYPE_BGP_LG_UNEXPECTED_ORIGIN:
                base = await _matching_bgp_lg_unexpected_origin_subjects(db, rule)
                matches = [(sid, disp, msg, None) for sid, disp, msg in base]
                subject_type = "bgp_lg_route"
            elif rule.rule_type == RULE_TYPE_BGP_LG_MORE_SPECIFIC:
                base = await _matching_bgp_lg_more_specific_subjects(db, rule)
                matches = [(sid, disp, msg, None) for sid, disp, msg in base]
                subject_type = "bgp_lg_route"
            elif rule.rule_type == RULE_TYPE_BGP_LG_ROUTE_FLAP:
                base = await _matching_bgp_lg_route_flap_subjects(db, rule, now)
                matches = [(sid, disp, msg, None) for sid, disp, msg in base]
                subject_type = "bgp_lg_route"
            elif rule.rule_type == RULE_TYPE_BGP_LG_MISSING_ADVERTISEMENT:
                base = await _matching_bgp_lg_missing_advertisement_subjects(db, rule)
                matches = [(sid, disp, msg, None) for sid, disp, msg in base]
                subject_type = "subnet"
            elif rule.rule_type == RULE_TYPE_DOMAIN_EXPIRING:
                expiring = await _matching_domain_expiring_subjects(db, rule, now)
                matches = [(sid, disp, msg, sev) for sid, disp, msg, sev in expiring]
                subject_type = "domain"
            elif rule.rule_type == RULE_TYPE_DOMAIN_NS_DRIFT:
                drift = await _matching_domain_drift_subjects(db, rule)
                matches = [(sid, disp, msg, None) for sid, disp, msg in drift]
                subject_type = "domain"
            elif rule.rule_type == RULE_TYPE_CIRCUIT_TERM_EXPIRING:
                expiring = await _matching_circuit_term_expiring_subjects(db, rule, now)
                matches = [(sid, disp, msg, sev) for sid, disp, msg, sev in expiring]
                subject_type = "circuit"
            elif rule.rule_type == RULE_TYPE_K3S_API_CERT_EXPIRING:
                expiring = await _matching_k3s_api_cert_expiring_subjects(db, rule, now)
                matches = [(sid, disp, msg, sev) for sid, disp, msg, sev in expiring]
                subject_type = "appliance"
            elif rule.rule_type == RULE_TYPE_SECRET_EXPIRING:
                expiring = await _matching_secret_expiring_subjects(db, rule, now)
                matches = [(sid, disp, msg, sev) for sid, disp, msg, sev in expiring]
                subject_type = "secret"
            elif rule.rule_type == RULE_TYPE_NODE_PRESSURE:
                pressured = await _matching_node_pressure_subjects(db, rule)
                matches = [(sid, disp, msg, sev) for sid, disp, msg, sev in pressured]
                # Subject is the Kubernetes node NAME — cluster nodes have no
                # row in this database, and the name is what every other
                # surface (Cluster screen, kubectl, the Fleet drilldown)
                # identifies them by.
                subject_type = "node"
            elif rule.rule_type == RULE_TYPE_CLUSTER_DNS_DEGRADED:
                degraded = await _matching_cluster_dns_subjects(db, rule)
                matches = [(sid, disp, msg, sev) for sid, disp, msg, sev in degraded]
                # Subject is the cluster itself. CoreDNS is cluster-scoped —
                # there is no row and no single node it belongs to, and which
                # node a replica sits on is already in the message.
                subject_type = "cluster"
            elif rule.rule_type == RULE_TYPE_DHCP_SCOPE_UNCOORDINATED:
                uncoordinated = await _matching_dhcp_scope_uncoordinated_subjects(db, rule, now)
                matches = [(sid, disp, msg, sev) for sid, disp, msg, sev in uncoordinated]
                # A scope held on Windows need not have a SpatiumDDI row, so the
                # subject is "<group id>:<cidr>", not a dhcp_scope id.
                subject_type = "dhcp_scope"
            elif rule.rule_type == RULE_TYPE_DHCP_RELAY_VIP_DIRECT_SOCKET:
                relay_vip_direct = await _matching_dhcp_relay_vip_direct_socket_subjects(db, rule)
                matches = [(sid, disp, msg, sev) for sid, disp, msg, sev in relay_vip_direct]
                subject_type = "dhcp_server_group"
            elif rule.rule_type == RULE_TYPE_DNS_BLOCKLIST_FEED_STALE:
                stale_feeds = await _matching_dns_blocklist_feed_stale_subjects(db, rule, now)
                matches = [(sid, disp, msg, sev) for sid, disp, msg, sev in stale_feeds]
                subject_type = "dns_blocklist"
            elif rule.rule_type == RULE_TYPE_DNS_POOL_HEALTH_STALE:
                stale_pools = await _matching_dns_pool_health_stale_subjects(db, rule, now)
                matches = [(sid, disp, msg, sev) for sid, disp, msg, sev in stale_pools]
                subject_type = "dns_pool"
            elif rule.rule_type == RULE_TYPE_DNS_SECONDARY_TRANSFER_FAILED:
                xfer_failed = await _matching_dns_secondary_transfer_failed_subjects(db, rule, now)
                matches = [(sid, disp, msg, sev) for sid, disp, msg, sev in xfer_failed]
                # "<server id>:<zone id>": one subject per secondary and zone.
                subject_type = "dns_secondary_zone"
            elif rule.rule_type == RULE_TYPE_DNS_SECONDARY_ZONE_STALE:
                zone_stale = await _matching_dns_secondary_zone_stale_subjects(db, rule, now)
                matches = [(sid, disp, msg, sev) for sid, disp, msg, sev in zone_stale]
                subject_type = "dns_secondary_zone"
            elif rule.rule_type == RULE_TYPE_DNS_TRANSFER_REFUSED:
                refused = await _matching_dns_transfer_refused_subjects(db, rule, now)
                matches = [(sid, disp, msg, sev) for sid, disp, msg, sev in refused]
                # "<zone id or name:zone>:<client ip>": one subject per pair.
                subject_type = "dns_zone_transfer"
            elif rule.rule_type == RULE_TYPE_DNS_TRANSFER_UNEXPECTED_CLIENT:
                unexpected = await _matching_dns_transfer_unexpected_client_subjects(db, rule, now)
                matches = [(sid, disp, msg, sev) for sid, disp, msg, sev in unexpected]
                subject_type = "dns_zone_transfer"
            elif rule.rule_type == RULE_TYPE_DNS_DELEGATION_UNHEALTHY:
                deleg = await _matching_dns_delegation_unhealthy_subjects(db, rule, now)
                matches = [(sid, disp, msg, sev) for sid, disp, msg, sev in deleg]
                subject_type = "dns_zone"
            elif rule.rule_type == RULE_TYPE_AGENT_CONFIG_REJECTED:
                rejected = await _matching_agent_config_rejected_subjects(db, rule)
                matches = [(sid, disp, msg, sev) for sid, disp, msg, sev in rejected]
                # One rule spans three tables, so the subject_type is the
                # generic "agent" and the subject_id carries the source —
                # same shape ``secret_expiring`` uses for its two credential
                # tables. Without the prefix a dns_server and a dhcp_server
                # sharing a UUID would collide into one event.
                subject_type = "agent"
            elif rule.rule_type == RULE_TYPE_DNSSEC_MULTI_SIGNER:
                multi = await _matching_dnssec_multi_signer_subjects(db, rule)
                matches = [(sid, disp, msg, sev) for sid, disp, msg, sev in multi]
                subject_type = "dns_zone"
            elif rule.rule_type == RULE_TYPE_LOG_FORWARD_DROPPING:
                dropping = await _matching_log_forward_dropping_subjects(db, rule, now)
                matches = [(sid, disp, msg, sev) for sid, disp, msg, sev in dropping]
                subject_type = "audit_forward_target"
            elif rule.rule_type == RULE_TYPE_AGENT_SPOOL_TRIMMED:
                trimmed_hits = await _matching_agent_spool_trimmed_subjects(db, rule, now)
                matches = [(sid, disp, msg, sev) for sid, disp, msg, sev in trimmed_hits]
                # Same prefixed "<table>:<id>" subject as agent_config_rejected.
                subject_type = "agent"
            elif rule.rule_type == RULE_TYPE_AGENT_VERSION_SKEW:
                skewed = await _matching_agent_version_skew_subjects(db, rule, now)
                matches = [(sid, disp, msg, sev) for sid, disp, msg, sev in skewed]
                # Same prefixed subject as the other agent rules.
                subject_type = "agent"
            elif rule.rule_type == RULE_TYPE_DNS_MEMORY_PRESSURE:
                pressure = await _matching_dns_memory_pressure_subjects(db, rule)
                matches = [(sid, disp, msg, sev) for sid, disp, msg, sev in pressure]
                subject_type = "dns_server_group"
            elif rule.rule_type == RULE_TYPE_AGENT_DAEMON_DEGRADED:
                dark = await _matching_agent_daemon_degraded_subjects(db, rule, now)
                matches = [(sid, disp, msg, sev) for sid, disp, msg, sev in dark]
                # Same shape as agent_config_rejected: the subject_id carries
                # the source table so a dns_server and a dhcp_server sharing
                # a UUID never collide into one event.
                subject_type = "agent"
            elif rule.rule_type == RULE_TYPE_DNS_RECORD_OP_FAILED:
                op_failed = await _matching_dns_record_op_failed_subjects(db, rule, now)
                matches = [(sid, disp, msg, sev) for sid, disp, msg, sev in op_failed]
                # Same prefixed subject as the other agent rules.
                subject_type = "agent"
            elif rule.rule_type == RULE_TYPE_DNS_AGENT_DUPLICATE_INSTANCE:
                duplicates = await _matching_dns_agent_duplicate_instance_subjects(db, rule, now)
                matches = [(sid, disp, msg, sev) for sid, disp, msg, sev in duplicates]
                # Same prefixed subject as the other agent rules.
                subject_type = "agent"
            elif rule.rule_type == RULE_TYPE_DHCP_AGENT_DUPLICATE_INSTANCE:
                dhcp_dups = await _matching_dhcp_agent_duplicate_instance_subjects(db, rule, now)
                matches = [(sid, disp, msg, sev) for sid, disp, msg, sev in dhcp_dups]
                # Same prefixed subject as the other agent rules.
                subject_type = "agent"
            elif rule.rule_type == RULE_TYPE_AGENT_BUNDLE_RENDER_FAILED:
                unrendered = await _matching_agent_bundle_render_failed_subjects(db, rule, now)
                matches = [(sid, disp, msg, sev) for sid, disp, msg, sev in unrendered]
                # Same subject shape as agent_config_rejected: the id carries
                # the table so the two rules' events never collide.
                subject_type = "agent"
            elif rule.rule_type == RULE_TYPE_APPLIANCE_STORAGE_DEGRADED:
                storage_hits = await _matching_appliance_storage_subjects(db, rule)
                matches = [(sid, disp, msg, sev) for sid, disp, msg, sev in storage_hits]
                subject_type = "appliance"
            elif rule.rule_type == RULE_TYPE_APPLIANCE_DISK_SMART_FAILING:
                smart_hits = await _matching_appliance_disk_smart_subjects(db, rule)
                matches = [(sid, disp, msg, sev) for sid, disp, msg, sev in smart_hits]
                subject_type = "appliance"
            elif rule.rule_type == RULE_TYPE_APPLIANCE_DISK_WEAR_HIGH:
                wear_hits = await _matching_appliance_disk_wear_subjects(db, rule)
                matches = [(sid, disp, msg, sev) for sid, disp, msg, sev in wear_hits]
                subject_type = "appliance"
            elif rule.rule_type == RULE_TYPE_APPLIANCE_DISK_USAGE:
                disk_hits = await _matching_appliance_disk_usage_subjects(db, rule, now)
                matches = [(sid, disp, msg, sev) for sid, disp, msg, sev in disk_hits]
                subject_type = "appliance"
            elif rule.rule_type == RULE_TYPE_APPLIANCE_HEARTBEAT_STALE:
                silent_nodes = await _matching_appliance_heartbeat_stale_subjects(db, rule, now)
                matches = [(sid, disp, msg, sev) for sid, disp, msg, sev in silent_nodes]
                subject_type = "appliance"
            elif rule.rule_type == RULE_TYPE_POSTGRES_INSTANCE_UNHEALTHY:
                pg_hits = await _matching_postgres_instance_subjects(db, rule, now)
                matches = [(sid, disp, msg, sev) for sid, disp, msg, sev in pg_hits]
                # The CNPG instance (pod) name: an instance has no row here.
                subject_type = "postgres_instance"
            elif rule.rule_type == RULE_TYPE_FIREWALL_APPLY_STALLED:
                stalled = await _matching_firewall_apply_stalled_subjects(db, rule, now)
                matches = [(sid, disp, msg, sev) for sid, disp, msg, sev in stalled]
                subject_type = "appliance"
            elif rule.rule_type == RULE_TYPE_SERVICE_TERM_EXPIRING:
                expiring = await _matching_service_term_expiring_subjects(db, rule, now)
                matches = [(sid, disp, msg, sev) for sid, disp, msg, sev in expiring]
                subject_type = "network_service"
            elif rule.rule_type == RULE_TYPE_DECOM_EXPIRING:
                expiring = await _matching_decom_expiring_subjects(db, rule, now)
                matches = [(sid, disp, msg, sev) for sid, disp, msg, sev in expiring]
                subject_type = "subnet"
            elif rule.rule_type == RULE_TYPE_SUBNET_CAPACITY_FORECAST:
                base = await _matching_subnet_capacity_forecast_subjects(db, rule)
                matches = [(sid, disp, msg, None) for sid, disp, msg in base]
                subject_type = "subnet"
            elif rule.rule_type == RULE_TYPE_SUBNET_HOLD_EXPIRING:
                expiring = await _matching_subnet_hold_expiring_subjects(db, rule, now)
                matches = [(sid, disp, msg, sev) for sid, disp, msg, sev in expiring]
                subject_type = "subnet_hold"
            elif rule.rule_type == RULE_TYPE_TLS_CERT_EXPIRING:
                expiring = await _matching_tls_cert_expiring_subjects(db, rule, now)
                matches = [(sid, disp, msg, sev) for sid, disp, msg, sev in expiring]
                subject_type = "tls_cert"
            elif rule.rule_type == RULE_TYPE_TLS_CERT_CHAIN_INVALID:
                invalid = await _matching_tls_cert_chain_invalid_subjects(db, rule)
                matches = [(sid, disp, msg, None) for sid, disp, msg in invalid]
                subject_type = "tls_cert"
            elif rule.rule_type == RULE_TYPE_TLS_CERT_UNREACHABLE:
                down = await _matching_tls_cert_unreachable_subjects(db, rule)
                matches = [(sid, disp, msg, None) for sid, disp, msg in down]
                subject_type = "tls_cert"
            elif rule.rule_type == RULE_TYPE_TLS_CERT_CHANGED:
                # Transition-once — latches the fingerprint pair + auto-resolves.
                op_, res_, dsy, dwh, dsm = await _evaluate_tls_cert_transition_rule(
                    db, rule, now, value_attr="fingerprint_sha256", what="fingerprint"
                )
                opened += op_
                resolved += res_
                delivered_syslog += dsy
                delivered_webhook += dwh
                delivered_smtp += dsm
                continue
            elif rule.rule_type == RULE_TYPE_TLS_CERT_ISSUER_CHANGED:
                # Transition-once on the issuing CA — cert-rotation deviation.
                op_, res_, dsy, dwh, dsm = await _evaluate_tls_cert_transition_rule(
                    db, rule, now, value_attr="issuer_cn", what="issuer"
                )
                opened += op_
                resolved += res_
                delivered_syslog += dsy
                delivered_webhook += dwh
                delivered_smtp += dsm
                continue
            elif rule.rule_type == RULE_TYPE_IP_BLOCKLISTED:
                listed_ips = await _matching_ip_blocklisted_subjects(db, rule)
                matches = [(sid, disp, msg, None) for sid, disp, msg in listed_ips]
                subject_type = "ip_blocklist"
            elif rule.rule_type == RULE_TYPE_SERVICE_RESOURCE_ORPHANED:
                orphans = await _matching_service_resource_orphaned_subjects(db, rule)
                matches = [(sid, disp, msg, None) for sid, disp, msg in orphans]
                subject_type = "network_service_resource"
            elif rule.rule_type == RULE_TYPE_CIRCUIT_STATUS_CHANGED:
                # Transition-style rule with its own evaluator that
                # latches ``(from, to, changed_at)`` snapshots and
                # auto-resolves after ``_TRANSITION_AUTO_RESOLVE_DAYS``.
                op_, res_, dsy, dwh, dsm = await _evaluate_circuit_status_changed_rule(
                    db, rule, now
                )
                opened += op_
                resolved += res_
                delivered_syslog += dsy
                delivered_webhook += dwh
                delivered_smtp += dsm
                continue
            elif rule.rule_type == RULE_TYPE_COMPLIANCE_CHANGE:
                # Audit-log-driven; opens one event per matching audit
                # row with its own auto-resolve window. Watermark stored
                # on the rule itself.
                op_, res_, dsy, dwh, dsm = await _evaluate_compliance_change_rule(db, rule, now)
                opened += op_
                resolved += res_
                delivered_syslog += dsy
                delivered_webhook += dwh
                delivered_smtp += dsm
                continue
            elif rule.rule_type in (
                RULE_TYPE_DOMAIN_REGISTRAR_CHANGED,
                RULE_TYPE_DOMAIN_DNSSEC_CHANGED,
            ):
                # Transition-once rules don't fit the open/resolve
                # symmetry — they have their own evaluator that
                # latches snapshots into AlertEvent.last_observed_value
                # and auto-resolves after _TRANSITION_AUTO_RESOLVE_DAYS.
                field_name, label = (
                    ("registrar", "registrar")
                    if rule.rule_type == RULE_TYPE_DOMAIN_REGISTRAR_CHANGED
                    else ("dnssec_signed", "DNSSEC status")
                )
                op_, res_, dsy, dwh, dsm = await _evaluate_domain_transition_rule(
                    db,
                    rule,
                    field_name=field_name,
                    rule_label=label,
                    now=now,
                )
                opened += op_
                resolved += res_
                delivered_syslog += dsy
                delivered_webhook += dwh
                delivered_smtp += dsm
                continue
            elif rule.rule_type in _EXTERNALLY_DRIVEN_RULE_TYPES:
                # Externally driven — a dedicated task creates / resolves
                # AlertEvent rows for these rules on its own schedule. The
                # general evaluator silently passes; falling through to the
                # warning below would log it once per 60 s tick.
                continue
            else:
                logger.warning("alert_unknown_rule_type", rule=str(rule.id), type=rule.rule_type)
                continue

            # Index current open events by subject_id for this rule.
            open_res = await db.execute(
                select(AlertEvent).where(
                    AlertEvent.rule_id == rule.id,
                    AlertEvent.resolved_at.is_(None),
                )
            )
            open_events = list(open_res.scalars().all())
            # #1578 — conformity events (subject_type="conformity") are
            # opened by the conformity engine against an ordinary rule;
            # no matcher here ever produces that subject_type, so the
            # resolve-if-unmatched pass below would close them within
            # a tick and the engine would not re-fire while the policy
            # keeps failing. They are not this evaluator's to manage.
            open_by_subject = {
                ev.subject_id: ev for ev in open_events if ev.subject_type != "conformity"
            }

            match_ids = {sid for sid, _, _, _ in matches}

            # #2498 — a manually resolved event for a subject that still
            # matches stays resolved, like the conformity engine's. The
            # suppression ends when the subject next stops matching (marked
            # here), so a later re-match opens a fresh event.
            manually_resolved = list(
                (
                    await db.execute(
                        select(AlertEvent).where(
                            AlertEvent.rule_id == rule.id,
                            _resolved_by_hand(),
                        )
                    )
                )
                .scalars()
                .all()
            )
            suppressed_ids: set[str] = set()
            for mev in manually_resolved:
                if mev.subject_id in match_ids:
                    suppressed_ids.add(mev.subject_id)
                else:
                    # Reassign, not mutate: JSONB isn't change-tracked in place.
                    mev.last_observed_value = {
                        **(mev.last_observed_value or {}),
                        "manual_cleared": True,
                    }

            # Open new events for unseen matches; escalate existing ones.
            for subject_id, display, marked, severity_override in matches:
                marked, held = _split_held(marked)
                message, threshold_idx = _unmark_thresholds(marked)
                existing = open_by_subject.get(subject_id)
                if existing is None and subject_id in suppressed_ids:
                    continue
                if existing is not None:
                    # Subject is already open. For the *_expiring rule
                    # family the matcher recomputes a per-row severity
                    # every tick that climbs info → warning → critical as
                    # the expiry date nears (issue #46). Bump the open
                    # event and re-deliver when that severity is *higher*
                    # than what's already recorded — never downgrade and
                    # never re-deliver on an unchanged severity (avoids
                    # 60 s notification spam). Non-escalating rules pass a
                    # stable severity, so the rank compare never trips and
                    # they're left untouched.
                    new_severity = _event_severity(rule.severity, severity_override)
                    # #3930 — the subject was renamed since the event opened.
                    # Follow it: the display, and the old name inside the
                    # stored message and peak (the peak is compared with the
                    # current message below, and a name is no reading).
                    old_display = existing.subject_display
                    if old_display and display and old_display != display:
                        lov0 = existing.last_observed_value or {}
                        existing.subject_display = display
                        existing.message = existing.message.replace(old_display, display)
                        if isinstance(lov0.get("peak_message"), str):
                            existing.last_observed_value = {
                                **lov0,
                                "peak_message": lov0["peak_message"].replace(old_display, display),
                            }
                    if _severity_rank(new_severity) > _severity_rank(existing.severity):
                        existing.severity = new_severity
                        # The peak stays clean; the stored (and delivered)
                        # message still says the subject is held (#3542).
                        if message:  # empty: a hold, nothing new to say
                            existing.message = f"{message} — {held}" if held else message
                            existing.last_observed_value = {
                                **(existing.last_observed_value or {}),
                                "peak_message": message,
                            }
                        ds, dw, dm = await _deliver_or_defer(rule, existing, targets)
                        # OR-in: a channel that delivered on open should
                        # stay flagged even if a later escalation skips it.
                        existing.delivered_syslog = existing.delivered_syslog or ds
                        existing.delivered_webhook = existing.delivered_webhook or dw
                        existing.delivered_smtp = existing.delivered_smtp or dm
                        if ds:
                            delivered_syslog += 1
                        if dw:
                            delivered_webhook += 1
                        if dm:
                            delivered_smtp += 1
                    elif message:
                        # An empty message is a hold (a backup run in progress):
                        # the event keeps the text it has.
                        #
                        # #2839 — severity did not rise, but the reading may
                        # have moved. The peak is the message stored when the
                        # event fired or last escalated (severity is the only
                        # measure of "worst" that holds for every rule type;
                        # nothing is inferred from numbers). Show the current
                        # reading beside it. Text only: delivery is triggered
                        # above, by severity alone.
                        lov = existing.last_observed_value or {}
                        peak = lov.get("peak_message") or existing.message
                        # #3233 — a threshold edit leaves the open event alone,
                        # so restate the threshold in the peak first.
                        peak = _restate_edited_thresholds(peak, message, threshold_idx)
                        if rule.rule_type not in _PEAK_READING_RULES:
                            # #4720 / #6124 — no "peak" worth keeping; the
                            # open event just shows the latest.
                            peak = message
                        composed = _compose_peak_and_now(peak, message, rule.rule_type)
                        if held:
                            composed = f"{composed} — {held}"
                        if composed != existing.message or lov.get("peak_message") != peak:
                            existing.message = composed
                            existing.last_observed_value = {**lov, "peak_message": peak}
                    continue
                event = AlertEvent(
                    rule_id=rule.id,
                    subject_type=subject_type,
                    subject_id=subject_id,
                    subject_display=display,
                    severity=_event_severity(rule.severity, severity_override),
                    message=message,
                    fired_at=now,
                )
                db.add(event)
                await db.flush()  # populate event.id for delivery payload
                ds, dw, dm = await _deliver_or_defer(rule, event, targets)
                event.delivered_syslog = ds
                event.delivered_webhook = dw
                event.delivered_smtp = dm
                opened += 1
                if ds:
                    delivered_syslog += 1
                if dw:
                    delivered_webhook += 1
                if dm:
                    delivered_smtp += 1
                # A matcher that lists one subject twice must not open it
                # twice — the open-event index is unique (#2261), so the
                # second insert would fail the whole rule.
                open_by_subject[subject_id] = event

            # Resolve open events whose subject no longer matches.
            for subject_id, event in open_by_subject.items():
                if subject_id in match_ids:
                    continue
                event.resolved_at = now
                resolved += 1
        except AlertDataUnavailable as exc:
            # Not a failure worth a traceback, and deliberately not treated as
            # "no matches": open events stay open, nothing new opens, and the
            # next tick with real data decides. Logged at info because during
            # a genuine outage this fires every 60 s.
            rule_failed = True
            logger.info(
                "alert_rule_eval_skipped_no_data",
                rule=rule_ref,
                rule_type=rule_type,
                reason=str(exc),
            )
        except Exception as exc:  # noqa: BLE001
            rule_failed = True
            logger.exception(
                "alert_rule_eval_failed",
                rule=rule_ref,
                rule_type=rule_type,
                error=str(exc),
            )
        finally:
            _DEFERRED_DELIVERIES.reset(queue_token)
            if not rule_failed:
                try:
                    # Flushes whatever the rule left pending (resolves,
                    # escalations), so a flush error lands here, on this
                    # rule, rather than on the commit for the whole pass.
                    await savepoint.commit()
                except Exception as exc:  # noqa: BLE001
                    rule_failed = True
                    logger.exception(
                        "alert_rule_eval_failed",
                        rule=rule_ref,
                        rule_type=rule_type,
                        error=str(exc),
                    )
                else:
                    pending.extend(rule_queue)
            if rule_failed:
                # Its opens / resolves were rolled back; so are its counts.
                opened, resolved, delivered_syslog, delivered_webhook, delivered_smtp = (
                    counts_before
                )
                # Unconditionally, not ``if savepoint.is_active``: a flush that
                # fails inside ``savepoint.commit()`` has already rolled back
                # to the SAVEPOINT and left the transaction DEACTIVE
                # (``is_active`` False) but still the session's current one.
                # Only ``rollback()`` closes it; skipping it left the session
                # needing a rollback, so the next rule's ``begin_nested()``
                # raised PendingRollbackError out of the pass.
                await savepoint.rollback()

    await db.commit()
    # Only now, with every event stored, does anything leave the building.
    ds_n, dw_n, dm_n = await deliver_deferred(db, pending, targets)
    # Then whatever an earlier pass queued and died before sending. After
    # this pass's own deliveries, so a delivery it just made is never stale.
    try:
        rs, rw, rm = await redeliver_stranded(db, targets, now=now)
    except SQLAlchemyError as exc:
        # The pass itself is committed; the stamps survive for the next one.
        logger.warning("alert_redeliver_stranded_failed", error=str(exc))
        await db.rollback()
        rs = rw = rm = 0
    ds_n, dw_n, dm_n = ds_n + rs, dw_n + rw, dm_n + rm
    return {
        "opened": opened,
        "resolved": resolved,
        "delivered_syslog": delivered_syslog + ds_n,
        "delivered_webhook": delivered_webhook + dw_n,
        "delivered_smtp": delivered_smtp + dm_n,
    }
