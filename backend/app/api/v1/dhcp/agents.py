"""DHCP agent endpoints: register, heartbeat, config long-poll, lease ingestion, ops ack.

Mirrors ``app.api.v1.dns.agents``. See docs/deployment/DNS_AGENT.md for the
protocol shape — DHCP reuses identical semantics.
"""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import os
import re
import time
import uuid
from collections import Counter
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Literal

import structlog
from fastapi import APIRouter, Depends, Header, HTTPException, Request, Response, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator
from sqlalchemy import inspect as sa_inspect
from sqlalchemy import or_, select
from sqlalchemy.exc import IntegrityError, PendingRollbackError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.api.deps import DB
from app.api.v1.dhcp._audit import write_audit
from app.config import settings
from app.core.agent_wake import (
    WAKE_TICK_SECONDS,
    WakeResult,
    collect_wake,
    dhcp_wake_channels,
    flush_collected_wakes,
    wake_subscription,
)
from app.core.celery_dispatch import dispatch
from app.core.db_transient import is_transient_db_error
from app.core.denial_audit import AgentAuthRefused
from app.core.dns_names import sanitize_host_label, sanitize_hostname
from app.core.http_etag import etag_matches, format_etag
from app.core.jwt_compat import JWTError
from app.core.versions import is_installed_target
from app.models.dhcp import (
    DHCPConfigOp,
    DHCPLease,
    DHCPScope,
    DHCPServer,
    DHCPServerGroup,
)
from app.models.logs import DHCPLogEntry
from app.models.metrics import DHCPMetricSample
from app.models.settings import PlatformSettings
from app.services import log_stream_forward
from app.services.agent_hold import held_for_approval
from app.services.agent_psk import (
    AGENT_KEY_ID_HEADER,
    key_id,
    reported_key_id,
    require_bootstrap_key,
)
from app.services.agents.config_apply import apply_reported_status
from app.services.agents.container_oom import effective_daemon_report, fresh_role_health
from app.services.agents.daemon_state import apply_reported_daemon_state
from app.services.agents.ingest_receipt import (
    DHCP_LOG_STREAM,
    BatchId,
    IngestAck,
    batch_ingested,
    claim_batch,
    duplicate_response,
)
from app.services.agents.instance_ownership import (
    AGENT_INSTANCE_HEADER,
    claim_poll,
    duplicate_instance_response,
    end_duplicate_episode,
    is_displaced,
    is_refused,
    lock_agent_name,
    name_in_use_response,
    parse_agent_instance,
    refuse_name_takeover,
    refuse_registration,
)
from app.services.agents.memory_status import apply_reported_memory
from app.services.agents.metric_samples import add_counters
from app.services.agents.server_gone import refresh_agent_server
from app.services.agents.spool_status import apply_reported_spool
from app.services.appliance.lldp import lldp_bundle
from app.services.appliance.ntp import ntp_bundle
from app.services.appliance.ownership import (
    owning_appliance_for_dhcp_agent,
    owning_appliance_for_dhcp_server,
)
from app.services.appliance.resolver import resolver_bundle
from app.services.appliance.snmp import snmp_bundle
from app.services.appliance.ssh import ssh_bundle
from app.services.appliance.syslog import syslog_bundle
from app.services.dhcp.agent_bundle import (
    RENDERED_BY_API,
    enqueue_renders,
    is_current,
    load_stored,
    render_and_store,
)
from app.services.dhcp.agent_token import (
    hash_token,
    mint_agent_token,
    needs_rotation,
    verify_agent_token,
)
from app.services.dhcp.ha_members import kea_ha_members
from app.services.dhcp.ipam_mirror import (
    DECLINED_NOTE,
    discovered_rows_a_lease_may_take,
    insert_ipam_mirror_row,
    lease_hostname_suppressed_subnets,
)
from app.services.dhcp.lease_cleanup import address_still_held
from app.services.dhcp.lease_history import RecordedLeaseEnds
from app.services.dhcp.normalize import (
    canonical_duid,
    is_unidentified,
    norm_duid,
    norm_ip,
    norm_mac,
)
from app.services.dhcp.relay_agent_info import circuit_and_remote, normalize_relay_hex
from app.services.dns.record_ops import purge_trashed_address_records
from app.services.e911.address_bindings import keep_row_if_registered
from app.services.ipam.utilization import recount_subnets_and_blocks
from app.services.lock_order import (
    claim_mirror_inserts,
    lock_address_rows,
    lock_scope_gates,
    lock_zones_for_addresses,
)
from app.tasks.prune_logs import log_retention_hours

logger = structlog.get_logger(__name__)
router = APIRouter(prefix="/agents", tags=["dhcp-agents"])

LONGPOLL_TIMEOUT_SECONDS = int(os.environ.get("DHCP_AGENT_LONGPOLL_TIMEOUT", "30"))
LONGPOLL_POLL_INTERVAL = 2.0


# ── Schemas ─────────────────────────────────────────────────────────────────


# #1567 — the only driver an agent binary can serve. The DHCP registry
# also names agentless drivers (windows_dhcp, fortigate) that the
# operator API accepts but no agent can register as; accepting one here
# only wrote a junk ``active`` server row before the agent crash-looped.
AGENT_CAPABLE_DRIVERS = frozenset({"kea"})


#: How many times a lease batch is run before it is refused, when each run
#: found a mirror row committed and held under it (#6290).
_HELD_ROW_TRIES = 3


class _MirrorRowHeld(Exception):
    """Another transaction holds a mirror row this lease batch has to write:
    the batch is rolled back and run again (#6290)."""


def _address_order(ip: str) -> tuple[int, int, str]:
    """Sort key of an address: version, then its number (#3480's write order)."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return (0, 0, ip)
    return (addr.version, int(addr), ip)


def _record_capabilities(server: DHCPServer, reported: list[str]) -> None:
    """Store what the agent says it renders; wake its group when that changes.

    The HA peer credential is gated on every Kea member advertising
    ``ha_peer_tls`` (``services/dhcp/ha_peer_auth.py``), so the moment the last
    member of a pair upgrades, BOTH members' bundles change. Waking the group
    channel makes the partner — parked in its long-poll — pick that up now
    rather than on the safety tick, which keeps the window where one side has
    switched and the other has not to seconds.
    """
    caps = sorted(set(reported))
    if (server.agent_capabilities or []) == caps and server.agent_capabilities is not None:
        return
    server.agent_capabilities = caps
    collect_wake(*dhcp_wake_channels(server))


def _record_applied_subnet_ids(server: DHCPServer, reported: list[int] | None) -> None:
    """Store the subnet ids the agent applied (#3790); wake the partner on change.

    Only overwritten when the heartbeat carries the field. The partner's bundle
    names this set (the HA ordering rule), so a change wakes the whole group
    rather than leaving the partner to the safety tick.
    """
    if reported is None:
        return
    ids = sorted(set(reported))
    if server.applied_subnet_ids == ids:
        return
    server.applied_subnet_ids = ids
    collect_wake(*dhcp_wake_channels(server))


class AgentRegisterRequest(BaseModel):
    # Bounds mirror the columns these land in (DHCPServer.name/host 255,
    # .driver 50, .agent_fingerprint 128, DHCPServerGroup.name 255) — an
    # over-length value used to reach asyncpg and surface as 500 instead
    # of the 422 it is.
    hostname: str = Field(max_length=255)
    driver: str = Field(default="kea", max_length=50)
    roles: list[str] = ["standalone"]
    version: str | None = Field(default=None, max_length=64)
    group_name: str | None = Field(default=None, max_length=255)
    fingerprint: str = Field(max_length=128)
    agent_id: str | None = None
    # What this agent renders (e.g. ``["ha_peer_tls"]``). Optional: an agent
    # that predates the field registers exactly as before.
    capabilities: list[Annotated[str, Field(max_length=64)]] | None = Field(
        default=None, max_length=32
    )

    @field_validator("driver")
    @classmethod
    def validate_driver(cls, v: str) -> str:
        if v not in AGENT_CAPABLE_DRIVERS:
            raise ValueError(
                f"driver must be one of {sorted(AGENT_CAPABLE_DRIVERS)} " "for agent registration"
            )
        return v


class AgentRegisterResponse(BaseModel):
    server_id: str
    agent_id: str
    agent_token: str
    token_expires_at: datetime
    config_etag: str | None
    pending_approval: bool


class LeaseFileRepair(BaseModel):
    """One lease file the DHCP container dealt with before Kea started (#6295).

    ``problem``: ``bad_header`` (Kea would not have started; the file was
    rewritten from its whole rows) or ``empty`` (the file had no content).
    ``kept_as`` names the copy of the original beside the lease file.
    """

    family: Literal[4, 6]
    file: str = Field(max_length=255)
    problem: str = Field(max_length=32)
    at: datetime | None = None
    rows_kept: int = Field(default=0, ge=0)
    rows_dropped: int = Field(default=0, ge=0)
    zero_bytes: int = Field(default=0, ge=0)
    kept_as: str | None = Field(default=None, max_length=255)


class AgentHeartbeatRequest(BaseModel):
    # #482 — reject a wrong-envelope heartbeat loudly instead of validating
    # into an all-default body (ops_ack=[] → the ACK loop runs 0× → 200 → the
    # agent clears its ACK buffer, losing the ACKs). Mirrors the DNS heartbeat
    # hardening (#430 D4). forbid requires this model to be a strict SUPERSET
    # of every field any DHCP agent sends: the pid / status /
    # lease_count_since_start telemetry below is accepted-but-unused so the
    # current agent's body validates, and the Phase 8f-2 slot fields keep
    # pre-Wave-C1 agents valid too.
    model_config = ConfigDict(extra="forbid")

    # Bounded to the column (String(64)); the heartbeat is the OTHER route
    # the same value arrives by, and leaving it unbounded here would let
    # an over-length version in through the side door that register now
    # rejects at the field.
    agent_version: str | None = Field(default=None, max_length=64)
    # #637 — running Kea daemon version, e.g. "3.0.3". MUST be declared here:
    # this model is extra="forbid", so an undeclared field would 422 every
    # heartbeat from a current agent.
    kea_version: str | None = None
    # What this agent renders, e.g. ``["ha_peer_tls"]``. Absent from an agent
    # that predates the field, which the handler records as "nothing" — so a
    # node rolled BACK to an older agent closes the HA peer-credential gate
    # again rather than being left a credential its Kea will not load.
    capabilities: list[Annotated[str, Field(max_length=64)]] | None = Field(
        default=None, max_length=32
    )
    # #3790 — Kea subnet ids the agent has applied (None = not reported).
    applied_subnet_ids: list[int] | None = Field(default=None, max_length=100000)
    # #5704 — whether the DISCOVER watch is counting: running | off | failed.
    # Absent from an older agent: the heartbeat then clears the stored state
    # (unknown, never "off" and never a stale "running").
    discover_watch: Literal["running", "off", "failed"] | None = None
    daemon: dict[str, Any] = {}
    # #882 — the agent's last config-apply verdict:
    # ``{status, etag, failed_etag, phase, error}``. See the DNS agent's
    # AgentHeartbeatRequest for why this stays a loose dict.
    config: dict[str, Any] = {}
    # #1077 — the agent's durable push spool (``SpoolManager.status()``):
    # bytes / entries queued, oldest entry, cumulative trim counters and a
    # per-stream breakdown. Loose dict at the edge for the same reason as
    # ``config``; ``apply_reported_spool`` validates it against
    # ``SpoolStatus`` and ignores (with a log line) a malformed report rather
    # than 422-ing the heartbeat. Absent (None) on a pre-#1077 agent, which
    # leaves the stored value untouched.
    spool: dict[str, Any] | None = None
    # #4193 — the agent's actual memory use (container used / peak / limit, Kea's
    # and the agent's RSS). Loose dict, validated by ``apply_reported_memory``;
    # see the DNS heartbeat model. Absent on an older agent.
    memory: dict[str, Any] | None = None
    # #6295 — lease files the DHCP container repaired (or found empty) before
    # starting Kea. Sent until one heartbeat carrying them is answered, and
    # written to the audit log. Absent from an older agent.
    lease_repairs: list[LeaseFileRepair] = Field(default_factory=list, max_length=20)
    # Bound the ACK list so a malformed / hostile heartbeat can't pin memory.
    ops_ack: list[dict[str, Any]] = Field(default_factory=list, max_length=5000)
    failed_ops_count: int = 0
    # Accepted-but-unused telemetry the current DHCP agent ships every beat
    # (agent/dhcp/spatium_dhcp_agent/heartbeat.py). Listed so extra="forbid"
    # doesn't 422 a real heartbeat; the handler doesn't read them today.
    pid: int | None = None
    status: str | None = None
    lease_count_since_start: int | None = None
    # Phase 8f-2 — agent reports its slot state + deployment environment.
    # See DNSServer agents.py for the per-field semantics. All optional
    # so older agents keep heartbeating without a 422.
    deployment_kind: str | None = None
    installed_appliance_version: str | None = None
    current_slot: str | None = None
    durable_default: str | None = None
    is_trial_boot: bool | None = None
    last_upgrade_state: str | None = None
    last_upgrade_state_at: datetime | None = None


class AgentHeartbeatResponse(BaseModel):
    server_id: str
    status: str
    acknowledged_at: datetime
    rotated_token: str | None = None
    rotated_expires_at: datetime | None = None


class HAStatusReport(BaseModel):
    """One ``ha-status-get`` observation, relayed upstream by the agent.

    ``state`` matches the Kea state names verbatim so the UI can
    present them without translation (``waiting`` / ``syncing`` /
    ``ready`` / ``normal`` / ``communications-interrupted`` /
    ``partner-down`` / ``hot-standby`` / ``load-balancing`` /
    ``backup`` / ``passive-backup`` / ``terminated``).

    ``raw`` carries the full Kea response. Only the partner's
    ``communication-interrupted`` is read from it (``_reported_ha_state``);
    nothing of it is stored.
    """

    state: str
    raw: dict[str, Any] | None = None


class LeaseEvent(BaseModel):
    ip_address: str
    # Required on a DHCPv4 lease — it is the lease's identity. Optional on a
    # DHCPv6 one (#1141): Kea records a hardware address only when it can
    # derive one, so most v6 leases arrive without; it is enrichment there.
    mac_address: str | None = None
    # DHCPv6 identity (#1141), required on a v6 lease: the client DUID and
    # the IA's IAID — what Kea itself keys a v6 lease on.
    duid: str | None = None
    iaid: int | None = Field(default=None, ge=0, le=0xFFFFFFFF)
    hostname: str | None = None
    client_id: str | None = None
    user_class: str | None = None
    state: str = "active"
    starts_at: datetime | None = None
    ends_at: datetime | None = None
    expires_at: datetime | None = None
    # #54 — the option-82 body Kea stored for the lease, as hex. Optional and
    # sent only for a relayed lease, so an agent that predates it is
    # unaffected; an older control plane ignores it, since this model does not
    # forbid extra keys (only the batch envelope does).
    relay_agent_info: str | None = None
    # A memfile deletion record (``lease4-del`` / ``lease6-del``, #1287): the
    # lease is gone on the server. It carries no end, and as its start that of
    # the lease it ended (#6251; an older agent sends none). It never creates a
    # lease row, and only retires one the control plane still lists.
    deleted: bool = False

    @field_validator("hostname")
    @classmethod
    def _sanitize_client_hostname(cls, v: str | None) -> str | None:
        # The client-supplied DHCP hostname arrives off the wire and flows
        # into IPAM.hostname + the lease row + DDNS. Fold it to a safe LDH
        # form at ingress (issue #597) rather than rejecting — a malformed
        # client hostname must never fail the lease ingest. Empty result →
        # None ("no usable hostname").
        if v is None:
            return None
        return sanitize_hostname(v) or None

    @field_validator("relay_agent_info", mode="before")
    @classmethod
    def _relay_agent_info_hex(cls, v: Any) -> str | None:
        # Off the wire from a relay, through Kea: anything that is not an
        # option-82 body is dropped, never a 422 — the lease itself must
        # still land (same stance as the hostname above).
        return normalize_relay_hex(v)

    @field_validator("duid")
    @classmethod
    def _canonical_duid(cls, v: str | None) -> str | None:
        # A DUID carrying zero bytes is left as sent for the handler to skip:
        # refusing it here would refuse the whole batch (#6280).
        if v is None or "\0" in v:
            return v
        return canonical_duid(v)

    @model_validator(mode="after")
    def _has_identity(self) -> LeaseEvent:
        # An unparseable address has no family to hold it to, and refusing it
        # here would refuse the whole batch; the handler skips it (#6280).
        try:
            family = ipaddress.ip_address(self.ip_address.strip()).version
        except ValueError:
            return self
        if family == 6:
            if not self.duid:
                raise ValueError("a DHCPv6 lease needs a duid")
            # The DUID is a v6 lease's identity, so a hardware address the
            # database cannot store (InfiniBand's is 20 octets, and the lease
            # snapshot sends it) does not cost the lease (#6280).
            if self.mac_address and not _storable_mac(self.mac_address):
                self.mac_address = None
        elif not self.mac_address:
            raise ValueError("a DHCPv4 lease needs a mac_address")
        return self


def _relay_columns(raw_hex: str | None) -> dict[str, str | None]:
    """The ``dhcp_lease`` option-82 columns for one event's body (#54).

    A body whose sub-options do not parse keeps its raw hex, with no
    circuit-id or remote-id read out of it.
    """
    circuit, remote = circuit_and_remote(raw_hex)
    return {
        "relay_agent_info": raw_hex,
        "relay_circuit_id": circuit,
        "relay_remote_id": remote,
    }


def _storable_mac(mac: str) -> bool:
    """Six octets, in any of the separator forms ``macaddr`` reads."""
    return re.fullmatch(r"[0-9a-fA-F]{12}", re.sub(r"[:.-]", "", mac)) is not None


def _unstorable_field(ev: LeaseEvent) -> str | None:
    """The field of one event the database would refuse, if any (#6280).

    A power cut leaves zero bytes in Kea's lease file, and an agent without
    the fix sends them on as part of an address. The database refuses the
    statement that carries one, which cost the batch's other leases too.
    """
    try:
        ipaddress.ip_address(ev.ip_address)
    except ValueError:
        return "ip_address"
    # A zone id (``fe80::1%eth0``) parses in Python and not in ``inet``.
    if "%" in ev.ip_address:
        return "ip_address"
    if ev.mac_address and not _storable_mac(ev.mac_address):
        return "mac_address"
    for name in ("duid", "client_id", "user_class", "state"):
        if "\0" in (getattr(ev, name) or ""):
            return name
    return None


def _utc(value: datetime) -> datetime:
    """Treat a naive timestamp as UTC so two lease times always compare."""
    return value if value.tzinfo is not None else value.replace(tzinfo=UTC)


#: #6144 — how far a Kea host's clock may be from this one before a lease's
#: start time is read as old (a lease first reported, no agent time sent) or as
#: wrong (a stored start that lies in the future).
_LEASE_CLOCK_SKEW = timedelta(minutes=5)


def _clock_offset(agent_time: str | None, now: datetime) -> timedelta | None:
    """What to add to a time of the agent's host, which is Kea's, to get ours.

    From the ``X-Agent-Time`` header, stamped as each request is sent, so a
    batch replayed from the spool carries the clock of the replay. None for an
    older agent, or a value that does not parse.
    """
    if not agent_time:
        return None
    try:
        return now - _utc(datetime.fromisoformat(agent_time))
    except (ValueError, OverflowError):
        return None


def _lease_sighted(
    held_start: datetime | None,
    ev_start: datetime | None,
    now: datetime,
    offset: timedelta | None,
) -> bool:
    """Does this report of a known lease show the client since the last one? (#6144)

    The agent sends its whole lease table after a start and after an outage, so
    a report alone says nothing about the client. Kea's start time (``cltt``)
    moves on a grant and on a renewal, and stays otherwise. Both sides of the
    comparison come from Kea's clock. A report with no start time carries no
    evidence either way and counts. So does an earlier start when the stored
    one is in the future: that clock has since been corrected.
    """
    if held_start is None or ev_start is None:
        return True
    held, ev = _utc(held_start), _utc(ev_start)
    if ev > held:
        return True
    return ev < held and held + (offset or timedelta()) > now + _LEASE_CLOCK_SKEW


def _sighting_time(starts_at: datetime | None, now: datetime, offset: timedelta | None) -> datetime:
    """When a grant or renewal reported now took place (#6144).

    Its start time in our clock, so one replayed after an outage is not read as
    happening at the replay. Without the agent's time the two clocks cannot be
    told apart: now.
    """
    if starts_at is None or offset is None:
        return now
    return min(now, _utc(starts_at) + offset)


def _first_sighting(
    starts_at: datetime | None, now: datetime, offset: timedelta | None
) -> datetime:
    """When the client of a lease not yet known here was last seen (#6144).

    A new server row or a restored database meets old leases first. Without the
    agent's time the start is taken only when it is clearly in the past.
    """
    if offset is None and starts_at is not None and _utc(starts_at) < now - _LEASE_CLOCK_SKEW:
        return _utc(starts_at)
    return _sighting_time(starts_at, now, offset)


def _lease_identity(
    ip: str, mac: str | None, duid: str | None, iaid: int | None
) -> tuple[Any, ...]:
    """What makes two lease reports the same lease (#1110, #1141).

    DHCPv4: the address + the client's MAC. DHCPv6: the address + DUID +
    IAID — most v6 leases carry no MAC, and one that does must not match a
    v4-shaped key. Normalised, because the event carries strings and a row
    read back from the database carries an ``IPv4Address`` / canonical MAC
    (the #1110 duplicate-row bug).
    """
    if duid:
        return (norm_ip(ip), "duid", norm_duid(duid), iaid)
    return (norm_ip(ip), "mac", norm_mac(mac or ""))


def _is_end(ev: LeaseEvent) -> bool:
    """Does this event say the lease is over?"""
    return ev.deleted or ev.state != "active"


def _ended_starts(events: list[LeaseEvent]) -> list[datetime | None]:
    """For each event that ends a lease, the start of the lease it ended (#6251).

    A current agent sends it. An older one sends a deletion record with no time
    at all; it ends the grant that precedes it in Kea's file, so it takes that
    one's start when the batch holds both. None for a grant, or when unknown.
    """
    granted: dict[tuple[Any, ...], datetime] = {}
    ended: list[datetime | None] = []
    for ev in events:
        key = _lease_identity(ev.ip_address, ev.mac_address, ev.duid, ev.iaid)
        if not _is_end(ev):
            if ev.starts_at is not None:
                granted[key] = ev.starts_at
            ended.append(None)
            continue
        start = ev.starts_at or (granted.get(key) if ev.deleted else None)
        ended.append(_utc(start) if start is not None else None)
    return ended


class LeaseEventBatch(BaseModel):
    # #428: forbid unknown top-level keys. ``leases`` defaults to [], so an
    # agent that posts the wrong envelope (e.g. the old ``{"events":[…]}``
    # shape) would otherwise validate to an EMPTY batch and the endpoint
    # would 200-no-op — silently dropping every lease. ``extra="forbid"``
    # turns that into a loud 422 the agent logs as ``lease_events_failed``
    # instead of a phantom success. (Per-event field drift already fails
    # loudly: ip_address/mac_address are required.)
    model_config = {"extra": "forbid"}

    # The agent batches up to 100 events per POST (``leases._BATCH_MAX_EVENTS``);
    # cap with generous headroom so a malformed/hostile client can't ship an
    # unbounded batch into the per-event ingestion loop.
    leases: list[LeaseEvent] = Field(default_factory=list, max_length=500)
    # #1077 — replay-dedupe key minted by the agent's spool.
    batch_id: BatchId = None


class DHCPFingerprintEntry(BaseModel):
    """One DHCP fingerprint observation pushed by the agent's scapy sniffer.

    All fields except ``mac_address`` are nullable — devices with
    minimal DHCP option chatter still produce a useful row even if
    fingerbank can't enrich them.
    """

    mac_address: str
    option_55: str | None = None
    option_60: str | None = None
    option_77: str | None = None
    client_id: str | None = None


class DHCPFingerprintBatch(BaseModel):
    fingerprints: list[DHCPFingerprintEntry]
    batch_id: BatchId = None


class DHCPOfferEntry(BaseModel):
    """One OFFER the agent's rogue-DHCP probe observed (issue #370)."""

    server_identifier: str
    source_ip: str
    source_mac: str | None = None
    giaddr: str | None = None
    offered_ip: str | None = None


class DHCPOfferBatch(BaseModel):
    offers: list[DHCPOfferEntry]
    batch_id: BatchId = None


class RAObservationEntry(BaseModel):
    """One ICMPv6 Router Advertisement the agent's RA sniffer observed (#524)."""

    source_ip: str
    source_mac: str | None = None
    prefixes: list[str] = Field(default_factory=list)
    managed_flag: bool = False
    other_flag: bool = False
    router_lifetime: int | None = None
    iface: str | None = None


class RAObservationBatch(BaseModel):
    observations: list[RAObservationEntry] = Field(default_factory=list, max_length=200)
    batch_id: BatchId = None


class DiscoverClientEntry(BaseModel):
    """One client MAC whose DISCOVER count in the window cleared the agent's floor (#4737)."""

    mac: str = Field(min_length=12, max_length=32)
    discovers: int = Field(ge=1, le=10_000_000)
    giaddr: str | None = Field(default=None, max_length=45)

    @field_validator("giaddr")
    @classmethod
    def _v_giaddr(cls, v: str | None) -> str | None:
        return _valid_ip_or_none(v)


class DiscoverRelayEntry(BaseModel):
    """One relay and how many distinct MACs it forwarded DISCOVERs for (#4737)."""

    giaddr: str = Field(max_length=45)
    discovers: int = Field(ge=1, le=10_000_000)
    distinct_macs: int = Field(ge=1, le=10_000_000)

    @field_validator("giaddr")
    @classmethod
    def _v_giaddr(cls, v: str) -> str:
        out = _valid_ip_or_none(v)
        if out is None:
            raise ValueError("giaddr must be an IP address")
        return out


def _valid_ip_or_none(v: str | None) -> str | None:
    if v is None or not v.strip():
        return None
    try:
        return str(ipaddress.ip_address(v.strip()))
    except ValueError as exc:
        raise ValueError("giaddr must be an IP address") from exc


class DiscoverRateBatch(BaseModel):
    window_seconds: int = Field(default=60, ge=10, le=3600)
    # The end of the counted window; the agent stamps it so a replayed batch
    # keeps its age. Omitted = now.
    window_end: datetime | None = None
    clients: list[DiscoverClientEntry] = Field(default_factory=list, max_length=500)
    relays: list[DiscoverRelayEntry] = Field(default_factory=list, max_length=200)
    batch_id: BatchId = None


# ── Batch-ingest responses (#1077) ──────────────────────────────────────────
#
# Every batch-ingest route answers an ``IngestAck`` subclass: the shared
# ``status`` / ``duplicate`` pair plus that route's own counters. A replayed
# batch (same ``batch_id``, already committed) comes back ``duplicate=true``
# with every counter at zero.


class LeaseEventsAck(IngestAck):
    upserted: int = 0
    # Entries the database could not store, left out of the batch (#6280).
    skipped: int = 0


class MacSightingsAck(IngestAck):
    recorded: int = 0
    new: int = 0


class DHCPMetricsAck(IngestAck):
    pass


class DHCPLogAck(IngestAck):
    inserted: int = 0
    dropped: int = 0
    #: Lines older than the control plane's activity-log retention
    #: (``PlatformSettings.log_retention_hours``, #2273), skipped rather than
    #: inserted into a table the nightly prune would empty straight away.
    expired: int = 0


class DHCPFingerprintsAck(IngestAck):
    upserted: int = 0
    dropped: int = 0
    enqueued: int = 0


class DHCPOffersAck(IngestAck):
    """Per-classification counts (``expected`` / ``acknowledged`` / ``rogue`` /
    ``skipped``) from ``record_offers``."""


class DiscoverRatesAck(IngestAck):
    clients: int = 0
    relays: int = 0
    skipped: int = 0


class RAObservationsAck(IngestAck):
    expected: int = 0
    acknowledged: int = 0
    rogue: int = 0
    skipped: int = 0


# ── Auth ────────────────────────────────────────────────────────────────────


async def _require_bootstrap_key(
    db: DB,
    x_dhcp_agent_key: str | None = Header(default=None, alias="X-DHCP-Agent-Key"),
) -> str:
    # #4738 — the configured key, or the previous one while an overlap is open.
    return await require_bootstrap_key(db, "dhcp", x_dhcp_agent_key)


async def _auth_any_agent(
    db: DB, authorization: str | None = Header(default=None)
) -> tuple[DHCPServer, dict[str, Any]]:
    """Verify the Bearer agent_token, return (server, jwt_payload).

    Takes a server still waiting for approval too: only for the config poll
    and the heartbeat. Every other agent route uses :func:`_auth_agent`.
    """
    if not authorization or not authorization.lower().startswith("bearer "):
        raise AgentAuthRefused(401, "Missing Bearer token", agent="dhcp", reason="missing_token")
    token = authorization.split(None, 1)[1].strip()
    try:
        payload = verify_agent_token(token)
    except JWTError as e:
        raise AgentAuthRefused(
            401, f"Invalid token: {e}", agent="dhcp", reason="invalid_token"
        ) from e
    server_id = payload.get("sub")
    if not server_id:
        raise AgentAuthRefused(401, "Token missing subject", agent="dhcp", reason="no_subject")
    server = await db.get(DHCPServer, uuid.UUID(server_id))
    if server is None or server.removing_at is not None:
        # A server that is being removed (#6977) answers like a gone one: 404 is
        # what makes an agent register again, and that gives it a new server.
        raise AgentAuthRefused(
            404,
            "Server not found",
            agent="dhcp",
            reason="server_gone",
            subject_id=server_id,
            proven=True,
        )
    if server.agent_token_hash and server.agent_token_hash != hash_token(token):
        raise AgentAuthRefused(
            401,
            "Stale token",
            agent="dhcp",
            reason="stale_token",
            subject_id=server.id,
            proven=True,
        )
    return server, payload


async def _auth_agent(
    auth: tuple[DHCPServer, dict[str, Any]] = Depends(_auth_any_agent),
) -> tuple[DHCPServer, dict[str, Any]]:
    """:func:`_auth_any_agent`, and the server is approved
    (:mod:`app.services.agent_hold`)."""
    if not auth[0].agent_approved:
        raise held_for_approval()
    return auth


def _reraise_if_database_gone(exc: Exception) -> None:
    """The lease pass logs and skips a failed DDNS / profiling / sighting
    step, but not one that failed because the database went away (#3017):
    the session is unusable from then on, and swallowing it only moved the
    failure to the next statement as a ``PendingRollbackError`` 500. Raised,
    it is the dependency-down 503, and the agent resends the batch.

    Deliberately the DATABASE classifier, not ``is_dependency_down``: that
    one also counts any ``ConnectionError`` / ``TimeoutError``, and a DNS
    server that refuses the DDNS update must stay a logged skip, not a 503
    that has the agent resend the whole batch into the same refusal."""
    if isinstance(exc, PendingRollbackError) or is_transient_db_error(exc):
        raise exc


# ── Endpoints ───────────────────────────────────────────────────────────────


@router.post(
    "/register",
    response_model=AgentRegisterResponse,
    responses={
        409: {
            "description": (
                "#3143 — another live agent process owns this server identity; "
                "this one is its refused duplicate, or (#7220) another agent "
                "under this server name was heard from within the last minute "
                "(header X-Spatium-Duplicate-Agent-Instance). No token is minted."
            )
        }
    },
)
async def agent_register(
    request: Request,
    body: AgentRegisterRequest,
    db: DB,
    _psk: str = Depends(_require_bootstrap_key),
    # #3143 — the registering process, as on its polls and heartbeats.
    agent_instance: str | None = Header(default=None, alias=AGENT_INSTANCE_HEADER),
) -> AgentRegisterResponse | JSONResponse:
    """Bootstrap registration — PSK → per-server JWT."""
    # #4677 — not while a restore is replaying: the fingerprint compared below
    # would be the archive's, and a mismatch un-approves the server.
    from app.core.restore_gate import defer_if_restoring  # noqa: PLC0415

    await defer_if_restoring(db, "registration")
    # #1068 — registration is the one agent call that CREATES a server
    # row, so it is the one that can undo the refuse-while-populated
    # guard on the core.dhcp toggle: delete the servers, disable the
    # module, and a still-running agent re-registers seconds later,
    # leaving a live server stranded behind a 404 surface.
    #
    # Declined with 403, never 404. A 404 is what tells an agent its
    # registration is gone and it should re-bootstrap from the PSK, so
    # answering 404 here would produce exactly the tight re-bootstrap
    # loop the ungated mount exists to avoid. 403 is terminal, logged by
    # the agent, and leaves an already-registered agent's config
    # long-poll and heartbeat working untouched.
    from app.services.feature_modules import is_module_enabled  # noqa: PLC0415

    if not await is_module_enabled(db, "core.dhcp"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                "The DHCP subsystem is disabled on this control plane, so "
                "new agents cannot register. Enable it on the Features & "
                "Integrations page."
            ),
        )
    require_approval = os.environ.get("DHCP_REQUIRE_AGENT_APPROVAL", "false").lower() == "true"
    client_ip = request.client.host if request.client is not None else None
    server: DHCPServer | None = None
    if body.agent_id:
        try:
            aid = uuid.UUID(body.agent_id)
        except ValueError as e:
            raise HTTPException(status_code=422, detail=f"Invalid agent_id: {e}") from e
        res = await db.execute(select(DHCPServer).where(DHCPServer.agent_id == aid))
        server = res.scalar_one_or_none()
        # #3143 (the DHCP side of #2219) — the refused half of a duplicate
        # pair is refused here too. Registering would mint it a token and
        # overwrite the server's one token hash, staling the owner's; the
        # owner then re-registers, staling this one's, and the pair trade
        # re-registrations forever. Before anything is written (the group
        # auto-create below included), so a refusal changes nothing but the
        # duplicate episode the server chip and alert read.
        if server is not None and await refuse_registration(
            db,
            server,
            parse_agent_instance(agent_instance),
            kind="dhcp",
            client_ip=client_ip,
        ):
            return duplicate_instance_response("DHCP", server.name)

    # #7220 — a second machine under a server's name has its own identity and
    # reaches the row by name. Refused while the row's agent is still heard
    # from, or both would hand out its addresses. The lock makes two
    # registrations at once take turns. Before the group block below, which
    # may create a group.
    await lock_agent_name(db, "dhcp", server.name if server is not None else body.hostname)
    if server is not None:
        await db.refresh(server)
    holder = server
    if holder is None:
        res = await db.execute(select(DHCPServer).where(DHCPServer.name == body.hostname))
        holder = res.scalar_one_or_none()
    if (
        holder is not None
        and holder.removing_at is None
        and not require_approval
        and await refuse_name_takeover(
            db,
            holder,
            body.fingerprint,
            holder.agent_last_seen,
            kind="dhcp",
            client_ip=client_ip,
        )
    ):
        return name_in_use_response("DHCP", holder.name)

    # #3202: an agent with no row yet that runs on an appliance lands in the
    # group the APPLIANCE is assigned, not the one its pod env names (DNS's
    # #2190 rule). On a cluster the appliance chart renders ONE dhcp-kea pod
    # template for every node, so it carries no node's DHCP group: a group in
    # it made a Fleet group move of one node replace the Kea pod on every node.
    # The env's group (a compose or Kubernetes agent's ``AGENT_GROUP``) still
    # decides for an agent no appliance claims. A row found below keeps its
    # group either way: moving a row is the control plane's job
    # (``dhcp_group_move``), never registration's.
    group: DHCPServerGroup | None = None
    if server is None:
        appliance = await owning_appliance_for_dhcp_agent(db, body.hostname)
        if appliance is not None and appliance.assigned_dhcp_group_id is not None:
            group = await db.get(DHCPServerGroup, appliance.assigned_dhcp_group_id)
            if group is not None and body.group_name and body.group_name != group.name:
                logger.warning(
                    "dhcp_agent_group_follows_appliance",
                    appliance_id=str(appliance.id),
                    hostname=body.hostname,
                    env_group=body.group_name,
                    assigned_group=group.name,
                    issue="#3202",
                )
    if group is None and body.group_name:
        res = await db.execute(
            select(DHCPServerGroup).where(DHCPServerGroup.name == body.group_name)
        )
        group = res.scalar_one_or_none()
        if group is None:
            group = DHCPServerGroup(
                name=body.group_name,
                description="Auto-created by DHCP agent registration",
            )
            db.add(group)
            await db.flush()

    if server is None:
        res = await db.execute(select(DHCPServer).where(DHCPServer.name == body.hostname))
        server = res.scalar_one_or_none()

    pending_approval = False
    created = server is None
    if server is None:
        agent_id = uuid.UUID(body.agent_id) if body.agent_id else uuid.uuid4()
        server = DHCPServer(
            name=body.hostname,
            driver=body.driver,
            host=body.hostname,
            port=67,
            roles=body.roles,
            status="active",
            server_group_id=group.id if group else None,
            agent_id=agent_id,
            agent_registered=True,
            agent_approved=not require_approval,
            agent_fingerprint=body.fingerprint,
            agent_version=body.version,
            agent_capabilities=sorted(set(body.capabilities or [])),
            description=(
                f"auto-registered agent v{body.version}" if body.version else "auto-registered"
            ),
        )
        pending_approval = require_approval
        db.add(server)
        await db.flush()
    else:
        # A new fingerprint waits for approval only when the operator switched
        # approval on, as on the DNS side: an agent that lost its state volume
        # has a new one, and the pre-shared key already proves it (#7184).
        if (
            require_approval
            and server.agent_fingerprint
            and server.agent_fingerprint != body.fingerprint
        ):
            server.agent_approved = False
            pending_approval = True
            logger.warning("dhcp_agent_fingerprint_mismatch", server_id=str(server.id))
        elif server.agent_fingerprint != body.fingerprint:
            end_duplicate_episode(server)  # #7313
        server.agent_fingerprint = body.fingerprint
        server.driver = body.driver
        server.roles = body.roles
        server.status = "active"
        server.agent_version = body.version
        _record_capabilities(server, body.capabilities or [])
        server.agent_registered = True
        if server.agent_id is None:
            server.agent_id = uuid.UUID(body.agent_id) if body.agent_id else uuid.uuid4()

    server.agent_key_id = key_id(_psk)
    token, exp = mint_agent_token(
        server_id=str(server.id),
        agent_id=str(server.agent_id),
        fingerprint=body.fingerprint,
    )
    server.agent_token_hash = hash_token(token)
    server.agent_last_seen = datetime.now(UTC)

    write_audit(
        db,
        user=None,
        action="dhcp.agent.register",
        resource_type="dhcp_server",
        resource_id=str(server.id),
        resource_display=body.hostname,
        new_value={"driver": body.driver, "version": body.version, "roles": body.roles},
    )
    # #2963 - an appliance-hosted Kea member joining an HA group gets its peer
    # URL from the node address instead of by hand (empty URLs only). Only
    # when this registration CREATED the row: an agent re-registers on every
    # restart, and refilling then would undo an operator who cleared a URL to
    # keep the pair from forming.
    if created:
        from app.services.dhcp.ha_peer_autofill import (  # noqa: PLC0415
            autofill_group_ha_peer_urls,
        )

        await autofill_group_ha_peer_urls(db, server.server_group_id, via="agent_register")
    await db.commit()
    await db.refresh(server)

    logger.info(
        "dhcp_agent_registered",
        server_id=str(server.id),
        hostname=body.hostname,
        pending_approval=pending_approval,
    )
    return AgentRegisterResponse(
        server_id=str(server.id),
        agent_id=str(server.agent_id),
        agent_token=token,
        token_expires_at=exp,
        config_etag=server.config_etag,
        pending_approval=pending_approval,
    )


@router.get("/config")
async def agent_config_longpoll(
    request: Request,
    db: DB,
    response: Response,
    if_none_match: str | None = Header(default=None, alias="If-None-Match"),
    agent_instance: str | None = Header(default=None, alias=AGENT_INSTANCE_HEADER),
    auth: tuple[DHCPServer, dict[str, Any]] = Depends(_auth_any_agent),
) -> Any:
    """Long-poll for config changes. Returns 304 if unchanged, bundle JSON otherwise.

    #3143 — one agent process owns the server at a time
    (``instance_ownership.claim_poll``, the DNS #2044 rules): a new process
    takes over at once, the one it displaced is refused with 409 if it polls
    again while the owner is live, and a poll whose process lost ownership
    while it waited returns nothing. A poll that names no process (an older
    agent) is served exactly as before.
    """
    server, _payload = auth
    instance = parse_agent_instance(agent_instance)
    if not server.agent_approved:
        response.headers["X-Spatium-Pending-Approval"] = "1"
        return {"pending_approval": True, "etag": None}
    if instance is not None and not await claim_poll(
        db,
        server,
        instance,
        kind="dhcp",
        client_ip=request.client.host if request.client is not None else None,
    ):
        return duplicate_instance_response("DHCP", server.name)

    deadline = asyncio.get_running_loop().time() + LONGPOLL_TIMEOUT_SECONDS
    stale_since: float | None = None
    async with wake_subscription(dhcp_wake_channels(server)) as wake:
        # #358 — subscribe before the first bundle build so a committed +
        # published config change wakes this poll immediately; Redis-down
        # degrades to the old LONGPOLL_POLL_INTERVAL sleep (see the DNS agent).
        while True:
            # #2040 — this session lives for the whole wait, and the sessionmaker
            # sets expire_on_commit=False, so no commit in the loop expires anything. A
            # re-query hands back the instances already in the identity map
            # WITHOUT overwriting their loaded attributes, so on every pass
            # after the first the bundle was rebuilt from the group, its
            # member servers, scopes, pools, classes and PlatformSettings as
            # they were when the poll parked. The wake arrived and changed
            # nothing; the edit reached the agent only when the long-poll timed
            # out and the agent reconnected on a fresh session. Expiring
            # everything makes each pass read committed state — the same thing
            # the first pass of a fresh request reads. Nothing in the loop
            # writes before the final commit, so no pending change is lost.
            db.expire_all()
            # Pick up server-row column changes a wake signals (fleet markers,
            # group, maintenance). The bundle re-queries the group and its
            # collections, which repopulates them; the server row it is handed
            # rather than re-selecting, so it is refreshed here.
            await refresh_agent_server(db, server)
            if server.removing_at is not None:
                # #6977 — deleted while this poll waited. It has no group any more,
                # and the config of that would have Kea drop every scope it serves.
                raise HTTPException(status_code=404, detail="Server not found")
            if instance is not None and server.agent_instance not in (None, instance):
                # #3143 — another agent process took the server over while
                # this poll waited: a replacement (this poll is the departed
                # agent's leftover) or a second live agent. Either way it must
                # not ship ops; the new owner's polls do.
                return duplicate_instance_response("DHCP", server.name)
            # #1111 — the bundle is rendered by the worker and served as stored;
            # the poll only builds it (inline) when no current one arrives
            # within the grace below.
            stored = await load_stored(db, server.id)
            if not is_current(server, stored):
                now = asyncio.get_running_loop().time()
                if stale_since is None:
                    stale_since = now
                    await enqueue_renders([server.id])
                if now - stale_since < settings.dhcp_agent_bundle_inline_grace_seconds and (
                    deadline - now > 0
                ):
                    # Hold for the worker's render; it wakes this channel when
                    # it stores one. Nothing is pending, end the read txn.
                    await db.commit()
                    if await wake.wait(min(1.0, deadline - now)) == WakeResult.SHUTDOWN:
                        deadline = asyncio.get_running_loop().time()
                    continue
                try:
                    await render_and_store(db, server, rendered_by=RENDERED_BY_API)
                    await db.commit()
                    stored = await load_stored(db, server.id)
                except Exception:
                    await db.rollback()
                    # The rollback expired everything this pass loaded.
                    await refresh_agent_server(db, server)
                    stored = await load_stored(db, server.id)
                    if stored is None:
                        raise
                    # Cache fallback (non-negotiable #5): an older stored
                    # bundle beats failing the poll.
                    logger.exception("dhcp_agent_bundle_inline_render_failed")
            stale_since = None
            assert stored is not None  # noqa: S101 — is_current or the render above
            # #3241: a bundle with no failover block tells the agent to run no
            # HA hook, so it stops reporting an HA state. Whatever state it
            # reported last describes a relationship the server has left (its
            # group's mode, its group, its partner or its peer URL changed), and
            # every way out of HA ends in this bundle, so it is forgotten here.
            # On every pass: a poll that answers 304 clears a stale row too.
            if not stored.has_failover and _forget_ha_state(server):
                await db.commit()
                logger.info("dhcp_ha_state_cleared", server_id=str(server.id), why="no_ha_hook")
            # Issue #153 — fold the rendered snmpd.conf hash into the ETag
            # mix below so a Settings → Appliance → SNMP change wakes the
            # agent's long-poll even when nothing in the DHCP driver
            # bundle changed.
            settings_row = await db.get(PlatformSettings, 1)
            snmp_block = (
                snmp_bundle(settings_row)
                if settings_row is not None
                else {"enabled": False, "config_hash": "", "snmpd_conf": ""}
            )
            # Issue #154 — same pattern for chrony / NTP. ntp_bundle
            # returns a stable dict shape so the etag math below stays
            # uniform whether settings exist or not.
            ntp_block = (
                ntp_bundle(settings_row)
                if settings_row is not None
                else {
                    "enabled": False,
                    "allow_clients": False,
                    "config_hash": "",
                    "chrony_conf": "",
                }
            )
            # Issue #343 — same pattern for lldpd. Stable dict shape so the etag
            # math stays uniform whether settings exist or not.
            lldp_block = (
                lldp_bundle(settings_row)
                if settings_row is not None
                else {
                    "enabled": False,
                    "config_hash": "",
                    "lldpd_conf": "",
                    "daemon_args": "",
                }
            )
            # Issue #156 — same pattern for rsyslog. Stable dict shape so the
            # etag math stays uniform whether settings exist or not.
            syslog_block = (
                syslog_bundle(settings_row)
                if settings_row is not None
                else {
                    "enabled": False,
                    "config_hash": "",
                    "rsyslog_conf": "",
                    "ca_certs": {},
                }
            )
            # Issue #157 — same pattern for SSH. Stable dict shape so the
            # etag math stays uniform whether settings exist or not.
            ssh_block = (
                ssh_bundle(settings_row)
                if settings_row is not None
                else {
                    "enabled": False,
                    "config_hash": "",
                    "authorized_keys": "",
                    "sshd_conf": "",
                    "ssh_port": 22,
                    "allowed_source_networks": [],
                    "password_auth": True,
                    "key_count": 0,
                }
            )
            # Issue #158 — same pattern for systemd-resolved. Stable dict
            # shape so the etag math stays uniform whether settings exist
            # or not.
            resolver_block = (
                resolver_bundle(settings_row)
                if settings_row is not None
                else {"enabled": False, "config_hash": "", "resolved_conf": ""}
            )
            # Phase 8f-3 — mix the fleet-upgrade intent into the ETag so a
            # Fleet view change wakes the agent's long-poll even when the
            # driver-side bundle is unchanged. Deterministic — re-reading
            # the same DB state yields the same combined ETag.
            fleet_marker = (
                f"{server.desired_appliance_version}"
                f"|{server.desired_slot_image_url}"
                f"|{int(server.reboot_requested)}"
                f"|snmp:{int(bool(snmp_block.get('enabled')))}:{snmp_block.get('config_hash', '')}"
                f"|ntp:{int(bool(ntp_block.get('allow_clients')))}:{ntp_block.get('config_hash', '')}"
                f"|lldp:{int(bool(lldp_block.get('enabled')))}:{lldp_block.get('config_hash', '')}"
                f"|syslog:{int(bool(syslog_block.get('enabled')))}"
                f":{syslog_block.get('config_hash', '')}"
                f"|ssh:{int(bool(ssh_block.get('enabled')))}"
                f":{ssh_block.get('config_hash', '')}"
                f"|resolver:{int(bool(resolver_block.get('enabled')))}"
                f":{resolver_block.get('config_hash', '')}"
            )
            etag = (
                "sha256:"
                + hashlib.sha256(f"{stored.bundle_etag}|{fleet_marker}".encode()).hexdigest()
            )

            # Pending ops fast-path. Issue #182: paused servers don't ship
            # ops — they accumulate as ``pending`` and dispatch as soon as
            # the operator resumes.
            if server.maintenance_mode:
                pending_ops: list[dict[str, Any]] = []
            else:
                ops_res = await db.execute(
                    select(DHCPConfigOp).where(
                        DHCPConfigOp.server_id == server.id,
                        DHCPConfigOp.status == "pending",
                    )
                )
                pending_ops = [
                    {"op_id": str(o.id), "op_type": o.op_type, "payload": o.payload}
                    for o in ops_res.scalars().all()
                ]

            if not etag_matches(if_none_match, etag) or pending_ops:
                logger.info(
                    "dhcp_agent_config_200",
                    server_id=str(server.id),
                    etag=etag,
                    if_none_match=if_none_match,
                    etag_match=etag_matches(if_none_match, etag),
                    pending_ops=len(pending_ops),
                )
                server.config_etag = etag
                await db.commit()
                response.headers["ETag"] = format_etag(etag)
                return {
                    "server_id": str(server.id),
                    "etag": etag,
                    "bundle": json.loads(stored.body),
                    "pending_ops": pending_ops,
                    # Phase 8f-3 — fleet upgrade intent the operator set
                    # from the Fleet view. Agent reads desired_*, compares
                    # against its own installed version on next heartbeat /
                    # bundle pickup, and writes the slot-upgrade trigger
                    # if mismatched. Both values None when nothing pending.
                    "fleet_upgrade": {
                        "desired_appliance_version": server.desired_appliance_version,
                        "desired_slot_image_url": server.desired_slot_image_url,
                        # Phase 8f-8 — operator-triggered reboot intent.
                        # Agent fires the reboot-pending trigger when this
                        # flips to True; heartbeat handler clears it
                        # post-reconnect.
                        "reboot_requested": server.reboot_requested,
                    },
                    # Issue #153 — rendered snmpd.conf body + config hash.
                    # Agent writes the snmp-reload trigger when the hash
                    # differs from its last-rendered config; host-side
                    # spatiumddi-snmp-reload.path picks the file up and
                    # reloads snmpd.
                    "snmp_settings": snmp_block,
                    # Issue #154 — same shape for chrony / NTP. Agent
                    # writes ntp-config-pending on hash change; host-side
                    # spatiumddi-chrony-reload.path applies + reloads.
                    "ntp_settings": ntp_block,
                    # Issue #343 — rendered lldpd config + daemon args. Agent
                    # writes lldp-config-pending on hash change; host-side
                    # spatiumddi-lldp-reload.path applies + reloads lldpd.
                    "lldp_settings": lldp_block,
                    # Issue #156 — rendered rsyslog forward config + per-target
                    # CA PEMs. Agent writes syslog-config-pending on hash
                    # change; host-side spatiumddi-syslog-reload.path stages
                    # the conf + CA files, validates with rsyslogd -N1, and
                    # restarts rsyslog.
                    "syslog_settings": syslog_block,
                    # Issue #157 — rendered authorized_keys + sshd drop-in +
                    # source-scope CIDRs. Agent writes ssh-config-pending on
                    # hash change; host-side spatiumddi-ssh-reload.path stages
                    # the files, validates with sshd -t, applies the
                    # source-scoped nft drop-in, and reloads sshd.
                    "ssh_settings": ssh_block,
                    # Issue #158 — rendered systemd-resolved drop-in. Agent
                    # writes resolver-config-pending on hash change; host-side
                    # spatiumddi-resolved-reload.path stages the drop-in (or
                    # removes it on revert-to-automatic) and reloads
                    # systemd-resolved.
                    "resolver_settings": resolver_block,
                }
            remaining = deadline - asyncio.get_running_loop().time()
            if remaining <= 0:
                return Response(status_code=304, headers={"ETag": format_etag(etag)})
            # #3479: end this pass's read transaction before the wait, so the
            # bundle's reads (the op queue's among them) hold no lock through
            # it: a factory reset's TRUNCATE waited out whole holds, with every
            # reader after it queued behind the TRUNCATE. Nothing is pending
            # here (every write above commits on its own or answers), and the
            # next pass expires and re-reads everything anyway.
            await db.commit()
            if await wake.wait(min(WAKE_TICK_SECONDS, remaining)) == WakeResult.SHUTDOWN:
                # #3015 — this api process is stopping: end the hold now so the
                # next pass makes one last ETag check and answers 304, and the
                # agent re-polls another pod instead of being cancelled.
                deadline = asyncio.get_running_loop().time()


async def _apply_heartbeat_reports(
    request: Request, body: AgentHeartbeatRequest, db: AsyncSession, server: DHCPServer
) -> None:
    """What a heartbeat reports about the agent's host, daemon, config and
    spool — written only for the process that owns the server (#3143)."""
    # Capture the source IP so the operator can identify which host
    # the agent is on — the operator-set ``host`` column may not
    # match the real machine in NAT / distributed deployments.
    if request.client is not None:
        server.last_seen_ip = request.client.host
    if body.agent_version:
        server.agent_version = body.agent_version
    # #637 — only overwrite when the agent actually reported a version. A cold
    # daemon answers None, and clobbering a known-good value with NULL would
    # make the HA-skew preflight fall back to "unknown" for no reason.
    if body.kea_version:
        server.kea_version = body.kea_version
    _record_capabilities(server, body.capabilities or [])
    _record_applied_subnet_ids(server, body.applied_subnet_ids)
    # #5704 — assigned even when absent: a heartbeat without the field is an
    # agent that predates it (a rollback to 1.1.0), and the last value a newer
    # agent wrote must not outlive it. NULL reads as unknown, never "running".
    server.discover_watch_state = body.discover_watch

    # Phase 8f-2 — persist whatever slot state the agent reported. Only
    # overwrite when the agent actually sent a value (older agents
    # leave these as None, in which case we leave the DB columns
    # untouched rather than nulling out previously-known state).
    if body.deployment_kind is not None:
        server.deployment_kind = body.deployment_kind
    if body.installed_appliance_version is not None:
        server.installed_appliance_version = body.installed_appliance_version
    if body.current_slot is not None:
        server.current_slot = body.current_slot
    if body.durable_default is not None:
        server.durable_default = body.durable_default
    if body.is_trial_boot is not None:
        server.is_trial_boot = body.is_trial_boot
    if body.last_upgrade_state is not None:
        server.last_upgrade_state = body.last_upgrade_state
    if body.last_upgrade_state_at is not None:
        server.last_upgrade_state_at = body.last_upgrade_state_at

    # Phase 8f-7 — auto-clear operator intent once the agent confirms
    # the upgrade landed. See dns/agents.py for the full rationale.
    if (
        server.desired_appliance_version is not None
        and server.installed_appliance_version
        and is_installed_target(
            server.installed_appliance_version, server.desired_appliance_version
        )
        and (server.last_upgrade_state in ("done", None))
    ):
        server.desired_appliance_version = None
        server.desired_slot_image_url = None

    # Phase 8f-8 — clear reboot_requested once the agent reconnects
    # post-reboot. See dns/agents.py for the full rationale; ~15 s
    # safety margin so a near-instant heartbeat doesn't false-clear.
    if server.reboot_requested and server.reboot_requested_at is not None:
        elapsed = (datetime.now(UTC) - server.reboot_requested_at).total_seconds()
        if elapsed > 15:
            server.reboot_requested = False
            server.reboot_requested_at = None

    # #882 — the config-apply verdict. Pre-#882 a config Kea REFUSED still
    # reached here as a healthy heartbeat: the agent advanced its etag,
    # recorded success and stamped its readiness marker, so nothing on this
    # side ever learned the scope changes were not live.
    apply_reported_status(server, body.config, agent_kind="dhcp", server_id=str(server.id))
    # #1077 — spool state. Only written when the heartbeat carries it.
    apply_reported_spool(server, body.spool, agent_kind="dhcp", server_id=str(server.id))
    # #4193 — actual memory use, plus a sample for the history.
    await apply_reported_memory(
        db, server, body.memory, sample_model=DHCPMetricSample, agent_kind="dhcp"
    )
    # #1067 — the daemon state (the DHCP agent ships it as ``daemon`` and, from
    # the same dict, the top-level ``status``; ``daemon`` is the source). Same
    # gap as the DNS side: declared, accepted, never read.
    # #2023 — on the appliance the kubelet kills the whole dhcp-kea container
    # when Kea reaches its memory limit, the agent with it, so the restarted
    # agent reports ``ok`` over a kill it never saw. The supervisor carries the
    # kubelet's ``OOMKilled`` on its heartbeat; while that kill is current it is
    # the daemon state, whatever the agent says (the DNS handler's #2018 rule).
    now_utc = datetime.now(UTC)
    appliance = await owning_appliance_for_dhcp_server(db, server)
    daemon_report, daemon_stamp = effective_daemon_report(
        body.daemon,
        fresh_role_health(appliance, now_utc),
        server.driver,
        now_utc,
    )
    apply_reported_daemon_state(
        server,
        daemon_report,
        agent_kind="dhcp",
        server_id=str(server.id),
        now=min(daemon_stamp, now_utc),
    )


@router.post("/heartbeat", response_model=AgentHeartbeatResponse)
async def agent_heartbeat(
    request: Request,
    body: AgentHeartbeatRequest,
    db: DB,
    agent_instance: str | None = Header(default=None, alias=AGENT_INSTANCE_HEADER),
    auth: tuple[DHCPServer, dict[str, Any]] = Depends(_auth_any_agent),
    agent_key_header: str | None = Header(default=None, alias=AGENT_KEY_ID_HEADER),
) -> AgentHeartbeatResponse:
    server, payload = auth
    now = datetime.now(UTC)
    instance = parse_agent_instance(agent_instance)
    # #3143 — a process the owner displaced (the refused half of two live
    # agents on one identity, #2044's DHCP side) still heartbeats. Its
    # liveness and acks count; what it reports about its daemon, config,
    # spool and host describes a process that is not being served, so it
    # stays off the row.
    displaced = is_displaced(server, instance)
    # #4139 — the takeover that retires a predecessor's stale ``ok`` happens on
    # the announce heartbeat a new process sends before its boot apply, not on
    # its first config poll (which comes after). An older agent that names no
    # process is served exactly as before.
    if (
        instance is not None
        and not displaced
        and server.agent_instance not in (None, instance)
        and not await claim_poll(
            db,
            server,
            instance,
            kind="dhcp",
            now=now,
            client_ip=request.client.host if request.client is not None else None,
        )
    ):
        displaced = True
    server.agent_last_seen = now
    server.last_health_check_at = now
    server.status = "active"
    # #6295 — whichever process sends it: the agent drops the report once this
    # request is answered, and the repair happened on this server's volume.
    # Staged before the reports, whose first query writes the server row: the
    # audit-chain lock comes before that row, as in every DHCP change (#6717).
    for repair in body.lease_repairs:
        logger.warning(
            "dhcp_lease_file_repaired",
            server_id=str(server.id),
            **repair.model_dump(exclude={"at"}),
        )
        write_audit(
            db,
            user=None,
            action="dhcp.agent.lease_file_repaired",
            resource_type="dhcp_server",
            resource_id=str(server.id),
            resource_display=server.name,
            new_value=repair.model_dump(mode="json"),
        )
    if not displaced:
        await _apply_heartbeat_reports(request, body, db, server)
        # #4738 — which pre-shared key this agent has. An older agent sends
        # none, and what its registration recorded stays.
        if key_fp := reported_key_id(agent_key_header):
            server.agent_key_id = key_fp

    # A server waiting for approval was handed no op to acknowledge.
    for ack in body.ops_ack if server.agent_approved else []:
        op_id = ack.get("op_id")
        result = ack.get("result", "error")
        message = ack.get("message")
        if op_id:
            op = await db.get(DHCPConfigOp, uuid.UUID(op_id))
            if op is not None and op.server_id == server.id:
                op.status = "acked" if result == "ok" else "failed"
                op.error_msg = message
                op.acked_at = now

    rotated_token = None
    rotated_exp = None
    # #3143 (the DHCP side of #2219) — not for the refused half of a duplicate
    # pair: its new token's hash would replace the owner's and stale it. Its
    # token runs out instead, and the re-registration that follows is refused
    # until the owner stops.
    if needs_rotation(payload) and not is_refused(server, instance, now):
        rotated_token, rotated_exp = mint_agent_token(
            server_id=str(server.id),
            agent_id=str(server.agent_id),
            fingerprint=server.agent_fingerprint or "",
        )
        server.agent_token_hash = hash_token(rotated_token)

    await db.commit()
    return AgentHeartbeatResponse(
        server_id=str(server.id),
        status=server.status,
        acknowledged_at=now,
        rotated_token=rotated_token,
        rotated_expires_at=rotated_exp,
    )


@router.post("/lease-events", response_model=LeaseEventsAck)
async def agent_lease_events(
    body: LeaseEventBatch,
    db: DB,
    auth: tuple[DHCPServer, dict[str, Any]] = Depends(_auth_agent),
    x_agent_time: Annotated[str | None, Header()] = None,
) -> dict[str, Any]:
    """Bulk lease ingestion from the agent (:func:`_ingest_lease_events`).

    Then each DDNS name the batch took off an address is offered again to the
    client that held it, at the other addresses it has (#6294).
    """
    from app.services.dns.ddns import collect_freed_names

    server, _ = auth
    server_id, group_id = str(server.id), server.server_group_id
    # #6290 — a row the batch could not take out of order is one it must still
    # write: the agent counts an answered batch as delivered, and a release or
    # a decline is reported once. So nothing of the batch is committed, and the
    # next run finds the row and waits for it in id order.
    for attempt in range(_HELD_ROW_TRIES):
        try:
            with collect_freed_names() as freed:
                ack = await _ingest_lease_events(
                    body, db, server, freed, x_agent_time, again=attempt > 0
                )
            break
        except _MirrorRowHeld:
            await db.rollback()
            logger.debug("dhcp_lease_events_row_held", server=server_id, attempt=attempt + 1)
            server = await db.get_one(DHCPServer, uuid.UUID(server_id))
    else:
        logger.info("dhcp_lease_events_row_held_refused", server=server_id)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="An address of this batch is being written; retry.",
            headers={"Retry-After": "1"},
        )
    try:
        await _publish_freed_names(db, freed, server_id=server_id, group_id=group_id)
    except Exception as exc:  # noqa: BLE001
        # The batch is committed. As in the DDNS chunks: a lost database is
        # the agent's to resend, anything else waits for the next renewal.
        await db.rollback()
        _reraise_if_database_gone(exc)
        logger.warning("dhcp_agent_lease_ddns_freed_failed", server=server_id, error=str(exc))
    return ack


async def _ingest_lease_events(
    body: LeaseEventBatch,
    db: AsyncSession,
    server: DHCPServer,
    freed: set[tuple[str, str]],
    x_agent_time: str | None,
    *,
    again: bool = False,
) -> dict[str, Any]:
    """Bulk lease ingestion from the agent.

    Raises :class:`_MirrorRowHeld`, having committed nothing. ``again`` says an
    earlier run of this batch did, and then no renewal's row is left to its
    holder: that holder may be deleting it.

    In addition to upserting the DHCPLease row, we mirror live leases into
    IPAM as ``status='dhcp'`` rows (flagged ``auto_from_lease=True``) so the
    subnet view shows actively-leased addresses alongside manual ones.

    Policy:
      - Active lease + no IPAM row → create row with status='dhcp'.
      - Active lease + existing IPAM row that's 'available', already
        auto_from_lease, or 'discovered' with nothing of an operator's on it
        (#6392, ``discovered_rows_a_lease_may_take``) → overwrite
        hostname/MAC and flip to 'dhcp'.
      - Active lease + existing row that's manually allocated / static_dhcp
        / reserved → leave alone (operator owns that row; lease just
        co-exists in DHCPLease).
      - Released/expired lease → if the IPAM row is auto_from_lease, remove it —
        unless another server in the group still reports the lease active
        (an HA peer that has not reported the release yet, #1110).
    """
    from app.models.ipam import IPAddress
    from app.services.dhcp.pull_leases import (
        _find_containing_subnet,
        _load_scope_cache,
        _load_subnet_cache,
        _load_trashed_scope_nets,
    )
    from app.services.dns.ddns import DDNSReadCache, ddns_lease_writes_nothing
    from app.services.feature_modules import is_module_enabled

    server_id = str(server.id)
    group_id = server.server_group_id
    # #6280 — one entry the database cannot store is skipped, not the batch.
    events: list[LeaseEvent] = []
    skipped_fields: list[str] = []
    for event in body.leases:
        bad_field = _unstorable_field(event)
        if bad_field is None:
            # A copy: a run writes the client's identity into an event that
            # names none, and a batch can be run again (#6290).
            events.append(event.model_copy())
        else:
            skipped_fields.append(bad_field)
    unreadable = len(skipped_fields)
    if unreadable:
        # Field names only: the values are client-supplied bytes.
        logger.warning(
            "dhcp_lease_events_unreadable_skipped",
            server=server_id,
            skipped=unreadable,
            fields=sorted(set(skipped_fields)),
        )
        if not events:
            # Nothing usable: not a success. The agent counts it as rejected.
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="No lease in the batch has a readable address and identity.",
            )
    # #1077 — a replay of a batch already committed writes nothing. Claimed
    # before any write so the receipt and the rows share one transaction.
    if not await claim_batch(
        db, server_id=server.id, batch_id=body.batch_id, stream="dhcp.lease_events"
    ):
        # #3816 — the batch's DDNS runs after its commit, so a first attempt
        # that lost the database in it answered 503 with the receipt already
        # committed: this replay finishes the publishes. Idempotent: a name
        # already published is a no-op, and a row since released is gone.
        await _replay_deferred_ddns(db, events, server)
        # #6294 — the first attempt may have freed names it never offered
        # again. Which is not recorded, so every name a lease of this batch's
        # addresses has is looked at.
        freed |= await _names_at(
            db, {ev.ip_address for ev in events}, server_id=server_id, group_id=group_id
        )
        return duplicate_response(upserted=0, skipped=unreadable)
    now = datetime.now(UTC)
    offset = _clock_offset(x_agent_time, now)
    if not events:
        return {"upserted": 0, "skipped": unreadable}

    # New-device watch (issue #459) — only log MAC sightings to ip_mac_history
    # when the operator has opted in; keeps this hot ingestion path (up to 100
    # events/POST) at its current cost when the feature is off.
    watch_enabled = await is_module_enabled(db, "security.new_device_watch")
    # (ipam_row, mac, seen at) to classify after the mirror pass flushes ids.
    to_observe: list[tuple[IPAddress, str, datetime]] = []

    # ── Bulk preload (avoid the per-event N+1: this is the hottest DHCP
    # ingestion path, up to 100 events/POST). Three queries total instead
    # of ~3 per event. ──────────────────────────────────────────────────
    ips = list({ev.ip_address for ev in events})

    # Resolve subnets once (Python longest-prefix match, no per-IP SQL),
    # BEFORE the lease upsert so new rows get their scope FK stamped. #844:
    # prefer subnets actually scoped to this server's group — IPAM allows the
    # same CIDR in different IP spaces, and an unranked longest-prefix match
    # would mirror every customer's leases into one arbitrary space's subnet
    # (and fire DDNS into the wrong customer's zone). The IPAM mirror is
    # keyed by (subnet_id, address) below, which only disambiguates once the
    # subnet itself is resolved correctly.
    subnets = await _load_subnet_cache(db)
    scope_cache = await _load_scope_cache(db, server.server_group_id)
    # #3733 — and the group's scopes in the Trash, whose addresses take no event.
    trashed_scope_nets = await _load_trashed_scope_nets(db, server.server_group_id)
    # #2269 — scopes not set to ``on_lease`` keep the lease's hostname out of
    # IPAM; the mirror row itself is still written.
    no_hostname_subnets = await lease_hostname_suppressed_subnets(
        db, group_id=server.server_group_id
    )
    subnet_for_ip = {
        ip: _find_containing_subnet(ip, subnets, preferred_subnet_ids=set(scope_cache))
        for ip in ips
    }

    # #3480: every batch writes its rows in one order: (subnet, address).
    # The two agents of a group report the same leases, each in its own order
    # and cut into batches at its own points. A new lease row and a new
    # mirror row each hold their unique key until the batch commits, so two
    # batches inserting shared keys in different orders could each hold one
    # the other was about to insert: Postgres broke the wait with 40P01 and
    # one batch answered 500. In one order, the second batch waits for the
    # first and then finds its rows. The sort is stable, so one address's
    # events keep their order (a grant then its release, #2391's replays).
    def _write_order(ev: Any) -> tuple[str, int, int, str]:
        subnet = subnet_for_ip.get(ev.ip_address)
        subnet_key = str(subnet.id) if subnet is not None else ""
        return (subnet_key, *_address_order(norm_ip(ev.ip_address)))

    events = sorted(events, key=_write_order)

    def _scope_for_ip(ip: str) -> Any:
        subnet = subnet_for_ip.get(ip)
        return scope_cache.get(subnet.id) if subnet is not None else None

    # #3748 — the scopes' gates, shared, before the batch's first row lock:
    # a delete waiting for the scope row ``FOR UPDATE`` is not starved by a
    # second agent's batch joining the ``FOR KEY SHARE`` below.
    live_scope_ids = {
        scope_cache[sn.id]
        for sn in subnet_for_ip.values()
        if sn is not None and sn.id in scope_cache
    }
    await lock_scope_gates(db, live_scope_ids, exclusive=False)

    existing_leases = (
        (
            await db.execute(
                select(DHCPLease)
                .where(
                    DHCPLease.server_id == server.id,
                    DHCPLease.ip_address.in_(ips),
                )
                # #3624 — locked, by id, and re-read if the lock had to wait.
                # The expiry sweep marks a lapsed lease ``expired`` and holds
                # its row to commit. A plain read here returns the row as it
                # was before that, the update below then waits for the sweep,
                # and the session still holds ``state='active'``: assigning
                # ``active`` again is no change, so the state was never
                # written and a renewed lease stayed ``expired`` — which the
                # sweep's first pass (``active`` only) never takes again, so
                # its mirror and DNS records outlived it. Locking first makes
                # the wait happen here, ``populate_existing`` hands back what
                # the sweep committed, and the pass below restores the state,
                # the mirror and the DDNS from that. Id order, the first of
                # the batch's locks (dhcp_lease → ip_address → dns_zone →
                # audit chain), as the sweep takes its lease rows (#3605).
                .order_by(DHCPLease.id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
        )
        .scalars()
        .all()
    )
    # Keyed on the NORMALISED pair (#1110). The event carries strings; a row
    # loaded from the database carries an ``IPv4Address`` (asyncpg decodes
    # INET natively) — so keying the map on the raw values never matched a
    # stored lease, and every renewal event INSERTED another ``dhcp_lease``
    # row for the same lease instead of updating the one it had. Harmless-
    # looking until something counts rows per address: a release then only
    # ever reached the new row, leaving the original "active" until its
    # expiry, which kept a Kea HA partner's shared IPAM mirror alive.
    lease_by_key: dict[tuple[Any, ...], DHCPLease] = {
        _lease_identity(
            str(lease.ip_address),
            str(lease.mac_address) if lease.mac_address else None,
            lease.duid,
            lease.iaid,
        ): lease
        for lease in existing_leases
    }

    # #3733 — a scope in the Trash gets no lease, mirror or DDNS record back.
    # A scope delete stamps the scope and commits, then tears its leases down
    # in batches. A batch that read its caches before the stamp would insert
    # the deleted leases again (the locked read above skips them), stamped with
    # the trashed scope, with their mirrors and live A records; one that read
    # them after would do the same with no scope, through the global subnet
    # match. So the scopes the events resolve to are held FOR KEY SHARE to this
    # commit and read again here, after the lease rows (dhcp_lease, then
    # dhcp_scope, then ip_address: ``app.services.lock_order``): the delete
    # takes the scope row FOR UPDATE before its stamp, so it waits for a batch
    # that holds the scope, and a batch that comes after it waits for the
    # stamp and finds the scope gone. An event of a scope in the Trash is
    # history, as a superseded grant is (#2391): acknowledged, never written.
    gone_scope_ids: set[Any] = set()
    if live_scope_ids:
        still_live = set(
            (
                await db.execute(
                    select(DHCPScope.id)
                    .where(DHCPScope.id.in_(live_scope_ids), DHCPScope.deleted_at.is_(None))
                    .order_by(DHCPScope.id)
                    .with_for_update(read=True, key_share=True)
                    .execution_options(include_deleted=True)
                )
            )
            .scalars()
            .all()
        )
        gone_scope_ids = live_scope_ids - still_live
    trashed_scope_ids = gone_scope_ids | {scope_id for scope_id, _net in trashed_scope_nets}

    def _in_trash(ip: str) -> bool:
        """Is ``ip`` an address of a scope of this group in the Trash, and of
        no live one?"""
        subnet = subnet_for_ip.get(ip)
        if subnet is not None and subnet.id in scope_cache:
            return scope_cache[subnet.id] in gone_scope_ids
        try:
            addr = ipaddress.ip_address(norm_ip(ip))
        except ValueError:
            return False
        return any(addr in net for _scope_id, net in trashed_scope_nets)

    in_trash = {ip for ip in ips if _in_trash(ip)}
    if in_trash:
        logger.info(
            "dhcp_lease_events_for_trashed_scope_skipped",
            server=server_id,
            addresses=len(in_trash),
        )

    def _superseded(ev: Any, key: tuple[Any, ...]) -> bool:
        """Is this active event older than another client's live lease? (#2391)

        The agent re-sends its whole lease file after a restart, so an old
        client's grant can arrive after the address went to a new client.
        Such a grant is history: applying it would resurrect the old lease
        and re-point the IPAM mirror (MAC, hostname, DDNS) to the old
        client. Compared on the lease start Kea reports, so a genuine newer
        grant — a renewal, or a real new client — is never held back. An
        event with no start time carries no evidence and is applied.

        The other way round is :func:`_end_earlier_grants`.
        """
        if ev.state != "active" or ev.starts_at is None:
            return False
        ev_start = _utc(ev.starts_at)
        for other_key, other in lease_by_key.items():
            if other_key == key or other.state != "active" or other.starts_at is None:
                continue
            if norm_ip(str(other.ip_address)) != norm_ip(ev.ip_address):
                continue
            if other.expires_at is not None and _utc(other.expires_at) <= now:
                continue
            if _utc(other.starts_at) > ev_start:
                return True
        return False

    def _superseded_already(ev: Any, key: tuple[Any, ...]) -> bool:
        """Is this a grant of a lease a later client's grant ended? (#6391)

        Kea writes no end for such a lease on the member that was away, so a
        replay of its lease file carries the grant alone, and #6251's "this
        batch ends it again" never sees it. History holds the end. A grant up
        to the start it names is that past; the client's next real grant of
        the address starts later.
        """
        lease = lease_by_key.get(key)
        if ev.state != "active" or ev.deleted or ev.starts_at is None:
            return False
        if lease is not None and lease.state == "active":
            return False
        ended = latest_start.get(key) or (lease.starts_at if lease is not None else None)
        ended = ended or ev.starts_at
        return _utc(ev.starts_at) <= _utc(ended) and recorded_ends.holds_superseded(
            server.id, ev.ip_address, ev.mac_address, ev.duid, ev.iaid, ended
        )

    def _declining_lease(ev: Any) -> DHCPLease | None:
        """The lease a report that names no client is about (#6096).

        Kea clears the identity of a declined lease, so the report has only
        the address and the decline's time: it is the latest grant of that
        address made before then. A deletion record (probation over) only
        ever retires a lease already marked declined.
        """
        declined_at = _utc(ev.starts_at) if ev.starts_at is not None else None
        in_probation = ev.ends_at is not None and _utc(ev.ends_at) > now
        epoch = datetime.min.replace(tzinfo=UTC)
        found = [
            row
            for row in lease_by_key.values()
            if norm_ip(str(row.ip_address)) == norm_ip(ev.ip_address)
            and not is_unidentified(row.mac_address, row.duid)
            and (declined_at is None or row.starts_at is None or _utc(row.starts_at) <= declined_at)
            and (
                row.state == "declined"
                or (not ev.deleted and (row.state == "active" or in_probation))
            )
        ]
        return max(
            found,
            key=lambda row: (
                _utc(row.starts_at) if row.starts_at is not None else epoch,
                row.state != "expired",
            ),
            default=None,
        )

    def _end_earlier_grants(key: tuple[Any, ...], ev: Any, lease: DHCPLease) -> None:
        """A later grant of an address ends another client's lease of it (#6391).

        Kea holds one lease per address, so a server that reports a grant to
        one client has none left for a client granted the address before. It
        may never say so: a member of a Kea HA pair that was away while the
        address changed hands gets the current leases from its partner, not
        the ends it missed, and its old row went on holding the address
        (``address_still_held``) until it expired. This server's rows only:
        a partner's list is for the partner to report.

        Start times come from Kea's clock, which can be stepped back and
        differs between the members of a pair, so a later start is not proof
        by itself. A grant whose own end history holds is a replay, and ends
        only leases that have ended too: a lease with no recorded end can be
        the one the client holds now.
        """
        ip = norm_ip(ev.ip_address)
        granted = _utc(ev.starts_at)
        ended_at = _sighting_time(ev.starts_at, now, offset)
        grant_is_over = recorded_ends.holds(lease)
        for other_key in clients_at.get(ip, ()):
            other = lease_by_key.get(other_key)
            if other_key == key or other is None or other.state != "active":
                continue
            # The latest start it has had, not that of an old row of it being
            # replayed earlier in this batch.
            started = latest_start.get(other_key) or other.starts_at
            if started is None or _utc(started) >= granted:
                continue
            other.starts_at = started
            if grant_is_over and not recorded_ends.holds(other):
                continue
            cut_short = other.expires_at is None or _utc(other.expires_at) > ended_at
            if cut_short:
                other.expires_at = ended_at
                if other.ends_at is None or _utc(other.ends_at) > ended_at:
                    other.ends_at = ended_at
            other.state = "expired"
            recorded_ends.record(
                db,
                other,
                lease_state="superseded" if cut_short else "expired",
                expired_at=_utc(other.expires_at or ended_at),
            )

    # #6051 — the ends this batch reports that history already holds: read
    # once for the batch, after the lease rows are locked, so an expiry sweep
    # that recorded one has committed.
    # An end is of the start its event reports, or, for a deletion record, of
    # the start the row holds (from storage, or from an earlier event here).
    ended_starts = _ended_starts(events)
    ended_ips = {norm_ip(ev.ip_address) for ev in events if _is_end(ev)}
    # #6391: and an address two clients have, where a grant ends the earlier,
    # or one a grant would give back to a client whose lease of it is not
    # active, which an earlier supersede may have ended.
    clients_at: dict[str, set[tuple[Any, ...]]] = {}
    for identity, stored in lease_by_key.items():
        if stored.state == "active":
            clients_at.setdefault(identity[0], set()).add(identity)
    for ev in events:
        if ev.state == "active" and not ev.deleted:
            identity = _lease_identity(ev.ip_address, ev.mac_address, ev.duid, ev.iaid)
            clients_at.setdefault(identity[0], set()).add(identity)
            known = lease_by_key.get(identity)
            if known is None or known.state != "active":
                ended_ips.add(identity[0])
    ended_ips |= {ip for ip, clients in clients_at.items() if len(clients) > 1}
    recorded_ends = await RecordedLeaseEnds.load(
        db,
        server_ids=[server.id],
        leases=[
            (ip, started_at)
            for ip, started_at in (
                *(
                    (norm_ip(ev.ip_address), ev.starts_at or ev.ends_at)
                    for ev in events
                    if not ev.deleted
                ),
                *(
                    (norm_ip(ev.ip_address), ended)
                    for ev, ended in zip(events, ended_starts, strict=True)
                    if ev.deleted
                ),
                *((norm_ip(str(row.ip_address)), row.starts_at) for row in existing_leases),
            )
            if ip in ended_ips
        ],
    )

    # #6251 — after a start the agent sends Kea's lease file from the first
    # row, and a spool replays old events: a release, and the grant before it,
    # that were applied already. ``over`` holds, per lease, the latest start
    # history has an end of and this batch ends again. A grant of the lease up
    # to that start is that past too.
    over: dict[tuple[Any, ...], datetime] = {}
    replayed: set[int] = set()
    for idx in range(len(events) - 1, -1, -1):
        ev, ended = events[idx], ended_starts[idx]
        if ev.ip_address in in_trash or is_unidentified(ev.mac_address, ev.duid):
            continue
        key = _lease_identity(ev.ip_address, ev.mac_address, ev.duid, ev.iaid)
        if _is_end(ev):
            if ended is not None and recorded_ends.holds_start(
                server.id, ev.ip_address, ev.mac_address, ev.duid, ev.iaid, ended
            ):
                over[key] = max(ended, over.get(key, ended))
        elif ev.starts_at is not None and key in over and _utc(ev.starts_at) <= over[key]:
            replayed.add(idx)

    # Upsert every DHCPLease first, then a single flush so new rows get
    # their ids before we wire dhcp_lease_id on the IPAM mirror.
    upserted = 0
    stale: set[int] = set()
    # #6144 — the latest start each lease has had, stored or in this batch.
    latest_start: dict[tuple[Any, ...], datetime | None] = {}
    for idx, ev in enumerate(events):
        if ev.ip_address in in_trash:
            stale.add(idx)  # #3733: its scope is in the Trash
            continue
        if idx in replayed:
            stale.add(idx)
            continue
        if is_unidentified(ev.mac_address, ev.duid):
            holder = _declining_lease(ev)
            if holder is None:
                stale.add(idx)
                continue
            # From here on the event is about that lease.
            ev.mac_address = str(holder.mac_address) if holder.mac_address else None
            ev.duid, ev.iaid = holder.duid, holder.iaid
        key = _lease_identity(ev.ip_address, ev.mac_address, ev.duid, ev.iaid)
        if _superseded(ev, key) or _superseded_already(ev, key):
            stale.add(idx)
            continue
        # #428: fall back to ends_at when the agent didn't send a distinct
        # expires_at (Kea ships the same absolute reclaim time as ends_at).
        # Without a non-NULL expires_at the time-based sweep_expired_leases
        # — which filters `expires_at IS NOT NULL` — can never reap the row.
        expires_at = ev.expires_at or ev.ends_at
        lease = lease_by_key.get(key)
        # #6251 — the end of a lease that history holds already takes nothing
        # away: from a lease that is over, or from a later grant of the same
        # client. An end history does not hold is applied, whatever its age.
        ended = ended_starts[idx]
        if lease is not None and ended is not None:
            newest = latest_start.get(key, lease.starts_at)
            # A declined lease is not over until Kea removes it. Its removal
            # is no replay, though a decline in the second of the grant left
            # history the start the removal carries.
            over_already = lease.state != "active" and not (
                ev.deleted and ev.state == lease.state == "declined"
            )
            if (
                over_already or (newest is not None and ended < _utc(newest))
            ) and recorded_ends.holds_start(
                lease.server_id, ev.ip_address, ev.mac_address, ev.duid, ev.iaid, ended
            ):
                stale.add(idx)
                continue
        cut_short = False
        # #6051: Kea's lease table gives a released lease a lifetime of 0, so
        # the snapshot reports it with no start time, and ``ends_at`` is the
        # time it was granted. Keep the start the row has, or take that one:
        # without it each later snapshot would record the same end again.
        starts_at = ev.starts_at
        if starts_at is None and ev.state != "active" and not ev.deleted:
            starts_at = (lease.starts_at if lease is not None else None) or ev.ends_at
        if ev.deleted:
            # #1287 — a deletion record never creates a lease (re-provision
            # had just removed it) and never rewrites a listed one's start.
            # A lease still listed is retired as expired, ending now at the
            # latest, so the normal expired path retracts its mirror + DDNS.
            if lease is None:
                stale.add(idx)
                continue
            lease.state = "expired"
            if lease.ends_at is None or _utc(lease.ends_at) > now:
                lease.ends_at = now
                cut_short = True
            if lease.expires_at is None or _utc(lease.expires_at) > now:
                lease.expires_at = now
        elif lease is not None and ev.state == "declined":
            # #6096: the row keeps who was granted the address and when. It
            # now runs to the end of Kea's probation period.
            lease.state = "declined"
            lease.ends_at = ev.ends_at
            lease.expires_at = expires_at
        elif lease is None:
            lease = DHCPLease(
                server_id=server.id,
                ip_address=ev.ip_address,
                mac_address=ev.mac_address,
                duid=ev.duid,
                iaid=ev.iaid,
                hostname=ev.hostname,
                client_id=ev.client_id,
                user_class=ev.user_class,
                state=ev.state,
                starts_at=starts_at,
                ends_at=ev.ends_at,
                expires_at=expires_at,
                last_seen_at=_first_sighting(starts_at, now, offset),
                **_relay_columns(ev.relay_agent_info),
                # #844 — wire the scope FK at ingestion so downstream
                # consumers (lease cleanup, mirror scoping) never have to
                # fall back to the space-ambiguous CIDR match.
                scope_id=_scope_for_ip(ev.ip_address),
            )
            db.add(lease)
            lease_by_key[key] = lease
            latest_start[key] = ev.starts_at
        else:
            held_start = latest_start.get(key, lease.starts_at)  # before this row
            # #5510: Kea's reclaimed copy of a lease carries an empty
            # host name; an expired/released row keeps the last name it
            # was seen with. A live lease's name still follows the wire.
            if ev.hostname or ev.state == "active":
                lease.hostname = ev.hostname
            if ev.mac_address:
                # A v6 lease's hardware address can arrive on a later report
                # than the lease itself; keep it once known (#1141).
                lease.mac_address = ev.mac_address
            lease.client_id = ev.client_id
            lease.user_class = ev.user_class
            lease.state = ev.state
            lease.starts_at = starts_at
            lease.ends_at = ev.ends_at
            lease.expires_at = expires_at
            # #6144 — only a grant or a renewal is a sighting. Kea's lease
            # table reports a released lease with no start: not one (#6251).
            sighted = (ev.starts_at is not None or ev.state == "active") and _lease_sighted(
                held_start, ev.starts_at, now, offset
            )
            if sighted:
                at = _sighting_time(ev.starts_at, now, offset)
                if lease.last_seen_at is None or at > lease.last_seen_at:
                    lease.last_seen_at = at
            latest_start[key] = (ev.starts_at if sighted else None) or held_start
            if ev.relay_agent_info is not None:
                # #54 — a renewal is unicast straight to the server, without
                # the relay and so without option 82; Kea keeps what it
                # stored, and so does this row. Only a new body replaces it.
                for column, value in _relay_columns(ev.relay_agent_info).items():
                    setattr(lease, column, value)
            if lease.scope_id is None or lease.scope_id in trashed_scope_ids:
                # Backfill legacy rows created before scope stamping (#844).
                # #3733: and a row still naming a scope in the Trash goes to
                # the live scope its address resolves to now (a new scope on
                # the same subnet), which keeps the old scope's teardown off it.
                lease.scope_id = _scope_for_ip(ev.ip_address)
        if ev.deleted or ev.state != "active":
            # #6051 — the lease ended: record who held the address, here, as
            # a later grant in this batch rewrites the row. A deletion record
            # that cut the lease short was not an expiry (``lease4-del``, or a
            # release, which the agent marks ``released``). Kea's end time can lie ahead of a release or a
            # decline, which is over by the time it is reported.
            ends_at = lease.ends_at or lease.expires_at
            if lease.state == "declined":
                ends_at = ev.starts_at  # the decline, not the probation's end
            recorded_ends.record(
                db,
                lease,
                lease_state=(
                    "released"
                    if ev.state == "released"
                    else "removed" if cut_short else lease.state
                ),
                expired_at=(
                    min(_utc(ends_at), now)
                    if ends_at is not None and lease.starts_at is not None
                    else now
                ),
            )
        elif ev.starts_at is not None:
            _end_earlier_grants(key, ev, lease)
        upserted += 1
    # #6144 — a stored start never goes back. A restarted agent re-reads Kea's
    # lease file oldest row first, over several batches, and a start left at an
    # old row would make the next one look like a renewal. Restored here, so
    # each event above still sees the lease as of its own row.
    for key, started in latest_start.items():
        if started is not None:
            lease_by_key[key].starts_at = started

    try:
        await db.flush()
    except IntegrityError as exc:
        # #2262 — the lease-identity unique indexes. A unique violation here
        # means another request for this server inserted the same lease
        # between our SELECT and this INSERT (a timed-out snapshot page still
        # running server-side while the tailer posts its next batch). The
        # global handler would answer 409, which the agent's spool classifies
        # as REJECTED and drops the whole batch with it. Answer 503 instead:
        # the agent retries, the retry finds the committed row and updates
        # it, and the receipt claimed above rolls back with this transaction
        # so the retry is not mistaken for a duplicate.
        if str(getattr(exc.orig, "sqlstate", "") or "") != "23505":
            raise
        # ``server`` is expired by the failed flush; log the id read up front.
        await db.rollback()
        logger.info("dhcp_lease_events_identity_race", server=server_id)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="A concurrent lease report for this server landed first; retry.",
            headers={"Retry-After": "1"},
        ) from exc

    # #6251 — the IPAM row and its DNS records follow each lease's last event
    # in the batch. A release that a later grant of the same client follows
    # is recorded above and takes neither away.
    last_event = {
        _lease_identity(ev.ip_address, ev.mac_address, ev.duid, ev.iaid): idx
        for idx, ev in enumerate(events)
        if idx not in stale
    }
    stale |= set(range(len(events))) - set(last_event.values())

    mirror_subnet_ids = {sn.id for sn in subnet_for_ip.values() if sn is not None}

    def _lease_row_hostname(row: IPAddress, ev: Any) -> str | None:
        """The name a mirror row we own carries once ``ev`` is applied."""
        if row.subnet_id in no_hostname_subnets:
            return row.hostname
        return (ev.hostname or row.hostname or "")[:253]

    # #3789 — read before locking, to find the renewals that change nothing.
    # Under Kea HA both members report every renewal, and each batch held all
    # its mirror rows to its commit, so the second member's batch of the same
    # renewals waited out the first one's whole batch (39 to 53% of its time
    # at 10 renewals a second). A grant whose mirror row already carries what
    # the event would write, and whose DDNS writes nothing (#3773), takes its
    # row ``SKIP LOCKED`` below instead: if another transaction holds it (the
    # other member's batch, writing the same values), this batch leaves the
    # address to it. A row this batch does get is re-read and goes through the
    # full pass as before. Only for an address with one event in the batch.
    seen_rows = (
        (
            (
                await db.execute(
                    select(IPAddress)
                    .where(
                        IPAddress.address.in_(ips),
                        IPAddress.subnet_id.in_(mirror_subnet_ids),
                    )
                    .execution_options(populate_existing=True)
                )
            )
            .scalars()
            .all()
        )
        if mirror_subnet_ids
        else []
    )
    seen_by_key = {(row.subnet_id, norm_ip(str(row.address))): row for row in seen_rows}
    grants_at: Counter[tuple[Any, str]] = Counter()
    for idx, ev in enumerate(events):
        subnet = subnet_for_ip.get(ev.ip_address)
        if idx not in stale and subnet is not None:
            grants_at[(subnet.id, norm_ip(ev.ip_address))] += 1

    def _mirror_unchanged(row: IPAddress, ev: Any) -> bool:
        """Would applying ``ev`` leave ``row`` as it is, but for the sighting
        stamp and the lease id (each member's own lease)?"""
        if not row.auto_from_lease or row.status != "dhcp" or row.last_seen_method != "dhcp":
            return False
        if row.hostname != _lease_row_hostname(row, ev):
            return False
        if ev.mac_address and (
            row.mac_address is None or norm_mac(str(row.mac_address)) != norm_mac(ev.mac_address)
        ):
            return False
        return True

    candidates: list[tuple[int, Any, Any, IPAddress]] = []
    for idx, ev in enumerate(events):
        subnet = subnet_for_ip.get(ev.ip_address)
        if idx in stale or subnet is None or ev.state != "active":
            continue
        key = (subnet.id, norm_ip(ev.ip_address))
        seen = seen_by_key.get(key)
        if again or seen is None or grants_at[key] != 1:
            continue
        lease = lease_by_key[_lease_identity(ev.ip_address, ev.mac_address, ev.duid, ev.iaid)]
        if lease.state != "active" or not _mirror_unchanged(seen, ev):
            continue
        candidates.append((idx, subnet, ev, seen))
    # #3776 — these checks write nothing between them, so they share one
    # read cache, as the under-lock checks below share theirs. Not the same
    # cache: the rows may change between this read and the lock, and the
    # under-lock checks must judge what they hold.
    seen_reads = DDNSReadCache()
    await seen_reads.prefetch_generated(db, [seen.id for *_x, seen in candidates])
    quiet_rows: dict[Any, list[int]] = {}
    for idx, subnet, ev, seen in candidates:
        try:
            quiet = await ddns_lease_writes_nothing(
                db,
                subnet=subnet,
                ipam_row=seen,
                client_hostname=ev.hostname,
                row_hostname=_lease_row_hostname(seen, ev),
                cache=seen_reads,
            )
        except Exception as exc:  # noqa: BLE001
            # As ``_ddns_quiet`` below: a bug in the reads is the full path.
            _reraise_if_database_gone(exc)
            logger.warning(
                "dhcp_agent_lease_ddns_check_failed",
                server=server_id,
                ip=ev.ip_address,
                error=str(exc),
            )
            quiet = False
        if quiet:
            quiet_rows.setdefault(seen.id, []).append(idx)

    # Bulk-load the existing IPAM mirror rows. Keyed by (subnet_id, address)
    # so overlapping ranges across spaces stay disambiguated (subnets were
    # resolved space-aware above).
    #
    # #2580 — row-locked, and only AFTER the lease upsert above has flushed.
    # The mirror pass below decides from the row's status (take over an
    # ``available`` row, leave a ``static_dhcp`` one alone), and a reservation
    # DELETE decides that same row's status from the lease table. On plain
    # reads each could read the other's pre-commit state and both commit
    # ``available`` beside the live lease. Holding the row lock while deciding
    # serialises the two: if the DELETE locks first, this read waits for its
    # commit and sees ``available``; if this locks first, the DELETE waits for
    # this commit, by which point the lease inserted above is visible to it.
    # Ordered by id, like ``static_ipam.lock_static_rows``, so concurrent
    # lockers never wait on each other in a cycle. Narrowed to the subnets
    # the events resolved to, so another space's row at the same address is
    # not locked for nothing. The #3789 renewals are not waited for (a
    # ``static_dhcp`` row is never one): taken after every waiting lock, so
    # this batch holds no row it took out of id order while it waits.
    ipam_existing = (
        list(
            (
                await db.execute(
                    select(IPAddress)
                    .where(
                        IPAddress.address.in_(ips),
                        IPAddress.subnet_id.in_(mirror_subnet_ids),
                        IPAddress.id.not_in(list(quiet_rows)),
                    )
                    .order_by(IPAddress.id)
                    .with_for_update()
                    .execution_options(populate_existing=True)
                )
            )
            .scalars()
            .all()
        )
        if mirror_subnet_ids
        else []
    )
    if quiet_rows:
        got = (
            (
                await db.execute(
                    select(IPAddress)
                    .where(IPAddress.id.in_(list(quiet_rows)))
                    .order_by(IPAddress.id)
                    # FOR NO KEY UPDATE: a renewal changes no key, and a
                    # foreign key's FOR KEY SHARE on the row is no holder.
                    .with_for_update(skip_locked=True, key_share=True)
                    .execution_options(populate_existing=True)
                )
            )
            .scalars()
            .all()
        )
        ipam_existing.extend(got)
        skipped = set(quiet_rows) - {row.id for row in got}
        # A row skipped above is held, or was deleted since the read. A
        # deleted one is no longer a renewal: its grant inserts it as usual.
        held = (
            set(
                (await db.execute(select(IPAddress.id).where(IPAddress.id.in_(list(skipped)))))
                .scalars()
                .all()
            )
            if skipped
            else set()
        )
        for row_id in held:
            stale.update(quiet_rows[row_id])
        if held:
            logger.debug(
                "dhcp_lease_events_renewals_left_to_holder",
                server=server_id,
                addresses=len(held),
            )
    # Normalised for the same reason as ``lease_by_key`` above (#1110): the
    # stored ``address`` is an ``IPv4Address``, the event's is a string. Raw
    # keys never matched a stored row, so a release / expiry event found no
    # mirror to tear down — the IPAM row and its DDNS records outlived the
    # lease until the time-based sweep caught up with its expiry — and every
    # active event for a known address fell through to a doomed INSERT that
    # only the #564 savepoint rescued.
    ipam_by_key: dict[tuple[Any, str], IPAddress] = {
        (row.subnet_id, norm_ip(str(row.address))): row for row in ipam_existing
    }

    def _apply_lease_fields(row: IPAddress, ev: Any, lease: Any) -> None:
        """Stamp lease state onto a mirror row we own (auto/available)."""
        row.hostname = _lease_row_hostname(row, ev)
        # A DHCPv6 lease usually has no MAC (#1141) — keep what the row has
        # rather than blanking it.
        row.mac_address = ev.mac_address or row.mac_address
        row.status = "dhcp"
        row.auto_from_lease = True
        if row.description == DECLINED_NOTE:
            row.description = ""
        row.dhcp_lease_id = str(lease.id) if lease.id else None
        # The lease IS the sighting (without it every Kea-sourced row read
        # "Seen: Never", #1141), as of the client's last grant or renewal, not
        # of this report (#6144). A later sighting on the row is kept.
        if row.last_seen_at is None or lease.last_seen_at > row.last_seen_at:
            row.last_seen_at = lease.last_seen_at
            row.last_seen_method = "dhcp"

    def _hold_declined_row(row: IPAddress, lease: Any) -> None:
        """Keep a mirror for a declined address (#6096): taken, nobody's."""
        row.hostname = ""
        row.mac_address = None
        row.status = "dhcp"
        row.auto_from_lease = True
        row.dhcp_lease_id = str(lease.id) if lease.id else None
        row.description = row.description or DECLINED_NOTE

    # Subnets whose mirror rows were created / taken over / deleted in this
    # batch; recounted ONCE after the pass (#3345), never per lease.
    recount_ids: set[Any] = set()

    def _new_mirror_row(subnet: Any, ev: Any, lease: Any) -> IPAddress:
        return IPAddress(
            subnet_id=subnet.id,
            address=ev.ip_address,
            hostname=("" if subnet.id in no_hostname_subnets else (ev.hostname or "")[:253]),
            mac_address=ev.mac_address,
            status="dhcp",
            auto_from_lease=True,
            dhcp_lease_id=str(lease.id) if lease.id else None,
            last_seen_at=lease.last_seen_at,
            last_seen_method="dhcp",
        )

    # #3480: the batch's new mirror rows first, in the order above, before
    # any lease's DDNS. A publish bumps its zone's serial, which holds the
    # zone row until the batch commits: a batch that held a zone row and then
    # waited for another batch's new row deadlocked with that batch waiting
    # to publish, whatever the two orders. Only for an address whose first
    # event in the pass is a grant: one that starts with a release still
    # meets no row there, and is inserted in the pass as before.
    created_for: dict[int, IPAddress] = {}
    visited: set[tuple[Any, str]] = set()
    to_create: list[tuple[int, tuple[Any, str], Any, Any, Any]] = []
    for idx, ev in enumerate(events):
        subnet = subnet_for_ip.get(ev.ip_address)
        if idx in stale or subnet is None:
            continue  # the pass skips these too
        lease = lease_by_key[_lease_identity(ev.ip_address, ev.mac_address, ev.duid, ev.iaid)]
        if ev.state == "active" and lease.state != "active":
            continue  # the pass skips these too
        key = (subnet.id, norm_ip(ev.ip_address))
        if key in visited:
            continue
        visited.add(key)
        if ev.state != "active" or key in ipam_by_key:
            continue
        to_create.append((idx, key, subnet, ev, lease))
    # #3789 — a new row the other member's batch is inserting right now is
    # left to it (its claim is held): this batch's INSERT would wait for that
    # batch's commit, seconds at load, and the second member's batch of a
    # first acquisition hit the 30 s command timeout. Only for an address
    # with one event in the batch, so no later event of it here is lost.
    claimed = await claim_mirror_inserts(
        db, {key for _i, key, *_rest in to_create if grants_at[key] == 1}
    )
    for idx, key, subnet, ev, lease in to_create:
        if grants_at[key] == 1 and key not in claimed:
            stale.add(idx)
            continue
        # #564: a concurrent Sync-DHCP / static-reservation writer may have
        # already committed this (subnet_id, address) pair. Insert inside a
        # savepoint so a unique-violation self-heals into the incumbent row
        # (the pass below then treats it as a row it found) instead of
        # 500-ing on uq_ip_address_subnet_address.
        # #6290: an incumbent another transaction holds is not waited for
        # here; the batch is run again, and waits for it in id order.
        ipam_row, created = await insert_ipam_mirror_row(
            db, _new_mirror_row(subnet, ev, lease), incumbent="skip"
        )
        if ipam_row is None:
            raise _MirrorRowHeld
        ipam_by_key[key] = ipam_row
        if created:
            recount_ids.add(subnet.id)
            created_for[idx] = ipam_row

    # #3617: every zone the pass's DDNS may write, locked in id order before
    # the first publish or revoke. Each one locks its own zones in order, but
    # one address's after another's are not, and a retraction took the
    # reverse zone before the forward zone (``app.services.lock_order``).
    #
    # #3773: a grant whose DDNS writes nothing (a renewal: its name already
    # published, still free, and unchanged) locks no zone, and the pass skips
    # its DDNS. Under Kea HA both peers report every renewal; with the zone
    # held to each batch's commit, the two peers' batches ran one after the
    # other, and at load stayed open past the agent's request timeout. Only
    # for an address with one event in the batch: a later event's state is
    # not this read's.
    events_at: Counter[tuple[Any, str]] = Counter()
    for idx, ev in enumerate(events):
        subnet = subnet_for_ip.get(ev.ip_address)
        if idx not in stale and subnet is not None:
            events_at[(subnet.id, norm_ip(ev.ip_address))] += 1
    ddns_quiet: set[int] = set()

    async def _ddns_quiet(subnet: Any, row: IPAddress, ev: Any) -> bool:
        # The check runs the reads the DDNS step runs, but outside its error
        # boundary below: a bug in them is the same logged skip it is there
        # (the grant takes the full path), never a 500 for the whole batch.
        try:
            return await ddns_lease_writes_nothing(
                db,
                subnet=subnet,
                ipam_row=row,
                client_hostname=ev.hostname,
                row_hostname=_lease_row_hostname(row, ev),
                cache=ddns_reads,
            )
        except Exception as exc:  # noqa: BLE001
            _reraise_if_database_gone(exc)
            logger.warning(
                "dhcp_agent_lease_ddns_check_failed",
                server=server_id,
                ip=ev.ip_address,
                error=str(exc),
            )
            return False

    # #3776 — the checks below write nothing between them, so the reads they
    # share (each address's generated records, each subnet's reverse zones)
    # are made once for the batch, not once per lease.
    ddns_reads = DDNSReadCache()
    await ddns_reads.prefetch_generated(
        db, [row.id for row in ipam_by_key.values() if row.auto_from_lease]
    )
    # #6392: the ``discovered`` rows a grant takes over, read once for the
    # batch from rows it holds locked.
    takeable = await discovered_rows_a_lease_may_take(db, list(ipam_by_key.values()))
    retracting: list[IPAddress] = []
    for idx, ev in enumerate(events):
        subnet = subnet_for_ip.get(ev.ip_address)
        key = (subnet.id, norm_ip(ev.ip_address)) if subnet is not None else None
        row = ipam_by_key.get(key) if key is not None else None
        if idx in stale or row is None or not (row.auto_from_lease or row.status == "available"):
            continue
        if ev.state != "active":
            retracting.append(row)
            continue
        if subnet is not None and events_at[key] == 1 and await _ddns_quiet(subnet, row, ev):
            ddns_quiet.add(idx)
        # A grant's publish runs after this transaction commits (#3816), so
        # it locks no zone here; only a retraction does.
    # #3687: the zones a release's purge of a trashed record writes are named
    # by ``retracting``; a grant's publish no longer runs in this transaction
    # (#3816), so a mirror created later in the pass needs no zone here.
    await lock_zones_for_addresses(db, retracting=retracting, ddns=True)

    # ── IPAM mirror pass ────────────────────────────────────────────────
    deferred_ddns: dict[tuple[Any, str], tuple[Any, str | None]] = {}
    # What each deferred name's last event granted (#4439), so the publish
    # re-checks the address's current lease: the other HA member may re-grant
    # it to another client between this commit and the publish.
    deferred_grants: dict[tuple[Any, str], tuple[str | None, str | None]] = {}
    for idx, ev in enumerate(events):
        if idx in stale:
            continue  # replayed grant of a lease another client has superseded (#2391)
        subnet = subnet_for_ip.get(ev.ip_address)
        if subnet is None:
            continue  # IP not in any known subnet — can't mirror
        lease = lease_by_key[_lease_identity(ev.ip_address, ev.mac_address, ev.duid, ev.iaid)]
        ipam_row = ipam_by_key.get((subnet.id, norm_ip(ev.ip_address)))

        is_active = ev.state == "active"
        # A grant whose lease ended later in this same batch (a replayed
        # grant + release) is history too: re-pointing the row would name a
        # client that no longer holds the address (#2391).
        if is_active and lease.state != "active":
            continue
        if is_active:
            if ipam_row is not None and created_for.get(idx) is ipam_row:
                pass  # created for this grant above, already carrying its fields
            elif ipam_row is None:
                # Only an address whose first event was a release, or a row
                # this batch already deleted (see the #3480 note above).
                ipam_row, created = await insert_ipam_mirror_row(
                    db, _new_mirror_row(subnet, ev, lease), incumbent="skip"
                )
                if ipam_row is None:
                    raise _MirrorRowHeld
                ipam_by_key[(subnet.id, norm_ip(ev.ip_address))] = ipam_row
                if created:
                    recount_ids.add(subnet.id)
                # A fresh insert already carries the right fields; only a
                # race-lost incumbent we own gets the same update a
                # pre-existing row would take (never a manual/static row).
                elif (
                    ipam_row.status == "available"
                    or ipam_row.auto_from_lease
                    or ipam_row.id in await discovered_rows_a_lease_may_take(db, [ipam_row])
                ):
                    if ipam_row.status != "dhcp":
                        recount_ids.add(subnet.id)
                    _apply_lease_fields(ipam_row, ev, lease)
            elif (
                ipam_row.status == "available"
                or ipam_row.auto_from_lease
                or ipam_row.id in takeable
            ):
                # Only a status change moves the count: a renewal of a row
                # already at ``dhcp`` (the common event) costs no recount.
                if ipam_row.status != "dhcp":
                    recount_ids.add(subnet.id)
                _apply_lease_fields(ipam_row, ev, lease)
            # else: manual/static — leave it alone

            # New-device watch: record the MAC sighting for this lease,
            # regardless of whether the IPAM row is auto/manual (a new MAC
            # squatting a static IP is exactly worth flagging). Deferred until
            # after the flush below so new rows have ids.
            if watch_enabled and ipam_row is not None and ev.mac_address:
                to_observe.append((ipam_row, ev.mac_address, lease.last_seen_at))

            # DDNS — mirrors services/dhcp/pull_leases.py. Only fires on
            # auto-from-lease rows inside DDNS-enabled subnets. Not here: a
            # publish holds its zone row to the commit, and under Kea HA the
            # other member's batch of the same new leases queued on it for
            # the whole batch (#3816). Collected, and run in short
            # transactions after this one commits. The last event of an
            # address names the hostname.
            if ipam_row is not None and ipam_row.auto_from_lease and idx not in ddns_quiet:
                dkey = (subnet.id, norm_ip(ev.ip_address))
                deferred_ddns[dkey] = (subnet, ev.hostname)
                deferred_grants[dkey] = (ev.mac_address, ev.hostname)

            # Auto-profile (Phase 1: active layer). Subnet-level opt-in;
            # the service applies the refresh-window dedupe + per-subnet
            # concurrency cap. Like the DDNS branch above, errors are
            # logged but never break the lease pass — profiling is
            # opportunistic.
            if ipam_row is not None and ipam_row.auto_from_lease:
                try:
                    from app.services.profiling.auto_profile import (
                        maybe_enqueue_for_lease,
                    )

                    await maybe_enqueue_for_lease(db, subnet=subnet, ipam_row=ipam_row)
                except Exception as exc:  # noqa: BLE001
                    _reraise_if_database_gone(exc)
                    logger.warning(
                        "dhcp_agent_lease_auto_profile_failed",
                        server=str(server.id),
                        ip=ev.ip_address,
                        error=str(exc),
                    )
        else:  # expired / released / declined
            # #6096 — a declined address is in use by something else: its
            # mirror stays, holding it in IPAM with no name, until Kea's
            # probation is over.
            declined = lease.state == "declined"
            if declined and ipam_row is None:
                if await address_still_held(db, lease, now=now):
                    continue
                ipam_row, created = await insert_ipam_mirror_row(
                    db, _new_mirror_row(subnet, ev, lease), incumbent="skip"
                )
                if ipam_row is None:
                    raise _MirrorRowHeld
                ipam_by_key[(subnet.id, norm_ip(ev.ip_address))] = ipam_row
                if created:
                    recount_ids.add(subnet.id)
                    _hold_declined_row(ipam_row, lease)
                    continue
            # #1110 — under Kea HA both peers report every lease, so a
            # release reaches us once per peer. The first to arrive must not
            # take the shared mirror + DDNS away while the other peer still
            # reports the lease active; the second one (or the expiry sweep,
            # if the other peer never reports) does.
            #
            # #1318 — nor while another client's lease on this server
            # holds the address. The agent re-reads its whole lease file on
            # every start, so an old client's grant and release of an address
            # arrive again after the address has gone to a new client, and
            # the release must not take the new client's mirror with it.
            if (
                ipam_row is not None
                and ipam_row.auto_from_lease
                and await address_still_held(db, lease, now=now)
            ):
                continue
            if ipam_row is not None and ipam_row.auto_from_lease:
                # Revoke DDNS BEFORE deleting the row — revoke reads
                # dns_record_id / hostname off the row to find what to
                # delete, and we don't want those fields gone yet.
                try:
                    from app.services.dns.ddns import revoke_ddns_for_lease

                    await revoke_ddns_for_lease(db, subnet=subnet, ipam_row=ipam_row)
                except Exception as exc:  # noqa: BLE001
                    _reraise_if_database_gone(exc)
                    logger.warning(
                        "dhcp_agent_lease_ddns_revoke_failed",
                        server=str(server.id),
                        ip=ev.ip_address,
                        error=str(exc),
                    )
                await purge_trashed_address_records(db, [ipam_row.id])  # #3186
                if declined:
                    _hold_declined_row(ipam_row, lease)
                    continue
                # An address a binding or a device names stays (#3899, #6952), free.
                if not await keep_row_if_registered(db, ipam_row):
                    await db.delete(ipam_row)
                recount_ids.add(subnet.id)
                ipam_by_key.pop((subnet.id, norm_ip(ev.ip_address)), None)

    # ── New-device watch: classify the collected MAC sightings (issue #459) ──
    # Flush first so freshly-created mirror rows have ids for the FK. Each
    # genuinely-new device writes a device.first_seen audit row, which the
    # after-commit publisher turns into a typed event (≤10 s) — the real-time
    # "something new joined" signal, independent of the 60 s alert tick.
    if to_observe:
        from app.api.v1.dhcp._audit import write_audit
        from app.services.ipam.discovery import record_mac_observation
        from app.services.ipam.new_device import MacObservationResult

        await db.flush()
        first_seen: list[tuple[IPAddress, MacObservationResult]] = []
        for ipam_row, mac, seen_at in to_observe:
            # A later released / expired / declined event in this same batch
            # deleted the row (the branch above), so there is no address left
            # to record the sighting against: its INSERT would only fail the
            # ip_mac_history foreign key (#1172).
            if ipam_row.id is None or sa_inspect(ipam_row).deleted:
                continue
            # One savepoint per sighting, so a sighting that fails rolls back
            # only itself (#1172). Without it the first failure aborted the
            # transaction and the batch was lost whole -- its leases, mirrors,
            # DDNS changes and dedupe receipt: the COMMIT ran as a rollback
            # behind a 200 the agent never resends, or, with DNS changes
            # pending, failed as a 500 the agent resends into the same failure.
            try:
                async with db.begin_nested():
                    result = await record_mac_observation(
                        db, ipam_row.id, mac, source="dhcp_lease", seen_at=seen_at
                    )
            except Exception as exc:  # noqa: BLE001
                _reraise_if_database_gone(exc)
                logger.warning(
                    "dhcp_agent_lease_mac_observation_failed",
                    server=str(server.id),
                    ip=str(ipam_row.address),
                    error=str(exc),
                )
                continue
            if result is not None and result.is_first_seen_new:
                first_seen.append((ipam_row, result))
        # Staged only after the last savepoint. Each savepoint flushes what is
        # pending when it begins, and the audit forwarder and event publisher
        # dispatch what a flush wrote on after_commit, which a savepoint's
        # release fires too: a device.first_seen written inside the loop would
        # go out before the batch itself committed.
        for ipam_row, result in first_seen:
            write_audit(
                db,
                user=None,
                action="first_seen",
                resource_type="ip_mac_observation",
                resource_id=f"{ipam_row.id}:{result.mac_address}",
                resource_display=f"{ipam_row.address} ({result.mac_address})",
                new_value={
                    "mac_address": result.mac_address,
                    "ip_address": str(ipam_row.address),
                    "source": "dhcp_lease",
                    "is_randomized": result.is_randomized,
                },
            )

    # #3345 — the mirror pass added / freed address rows; recount the touched
    # subnets and their block chains once, in the batch's own transaction.
    # No audit row follows: the only ones this batch writes (first_seen) are
    # staged above, so the recount's flush takes the audit-chain lock before
    # its row locks, and a batch without them never waits for that lock.
    await recount_subnets_and_blocks(db, recount_ids, audit_lock=False)
    await db.commit()
    await _publish_deferred_ddns(db, deferred_ddns, server_id=server_id, grants=deferred_grants)
    return {"upserted": upserted, "skipped": unreadable}


#: A deferred DDNS transaction (#3816) holds its zone rows for at most
#: ``_DDNS_HOLD_S`` of publishing, measured as it runs: it stops taking names
#: once that is spent and the rest go to the next transaction. The first one
#: takes ``_DDNS_CHUNK_START`` names; each next one is sized from what the last
#: one's names cost each, so the stop is the exception and a 100-name batch is
#: a few transactions. Every commit makes the DNS agents' next poll rebuild
#: and apply, so a commit per few names (this was 8) cost more than the lock
#: wait it saved.
_DDNS_CHUNK_START = 40
_DDNS_CHUNK_MIN = 8
_DDNS_CHUNK_MAX = 100
#: The longest the other member's batch should wait on a zone row one chunk of
#: ours holds. The whole batch held it before (#3816).
_DDNS_HOLD_S = 5.0


async def _replay_deferred_ddns(db: AsyncSession, events: list[Any], server: Any) -> None:
    """The DDNS a duplicate batch's grants still owe (#3816): each address's
    last event, when it is a grant, in its subnet."""
    from app.services.dhcp.pull_leases import (
        _find_containing_subnet,
        _load_scope_cache,
        _load_subnet_cache,
    )

    if not events:
        return
    subnets = await _load_subnet_cache(db)
    scope_cache = await _load_scope_cache(db, server.server_group_id)
    last: dict[str, Any] = {}
    for ev in events:
        last[ev.ip_address] = ev
    deferred: dict[tuple[Any, str], tuple[Any, str | None]] = {}
    grants: dict[tuple[Any, str], tuple[str | None, str | None]] = {}
    for ip, ev in last.items():
        if ev.state != "active":
            continue
        subnet = _find_containing_subnet(ip, subnets, preferred_subnet_ids=set(scope_cache))
        if subnet is not None:
            key = (subnet.id, norm_ip(ip))
            deferred[key] = (subnet, ev.hostname)
            grants[key] = (ev.mac_address, ev.hostname)
    await _publish_deferred_ddns(db, deferred, server_id=str(server.id), grants=grants)


def _client_of(lease: Any) -> tuple[str | None, str | None]:
    """(MAC, DUID) of a lease's client: a DHCPv6 lease is its DUID's (#1141),
    a DHCPv4 lease its MAC's."""
    if lease.duid:
        return (None, lease.duid)
    return (str(lease.mac_address).lower() if lease.mac_address else None, None)


def _group_server_ids(server_id: str, group_id: Any) -> Any:
    """This server and its partners in its group, as a subquery."""
    in_group = DHCPServer.id == uuid.UUID(server_id)
    if group_id is not None:
        in_group = or_(in_group, DHCPServer.server_group_id == group_id)
    return select(DHCPServer.id).where(in_group)


async def _named_leases_at(
    db: AsyncSession, addresses: set[str], *, server_id: str, group_id: Any
) -> list[tuple[Any, str]]:
    """Every lease row of the group at ``addresses`` that has a name, live or
    ended, with that name as DDNS would publish it."""
    from app.models.dhcp import DHCPLease

    if not addresses:
        return []
    res = await db.execute(
        select(DHCPLease)
        .where(
            DHCPLease.server_id.in_(_group_server_ids(server_id, group_id)),
            DHCPLease.ip_address.in_(sorted(addresses)),
            DHCPLease.hostname != "",
        )
        .execution_options(populate_existing=True)
    )
    return [(lease, sanitize_host_label(lease.hostname)) for lease in res.scalars().all()]


async def _names_at(
    db: AsyncSession, addresses: set[str], *, server_id: str, group_id: Any
) -> set[tuple[str, str]]:
    """``(address, name)`` for every name a lease at ``addresses`` has."""
    found = await _named_leases_at(db, addresses, server_id=server_id, group_id=group_id)
    return {(norm_ip(str(lease.ip_address)), name) for lease, name in found}


def _granted_at(lease: Any) -> datetime:
    """When a lease row was granted or last renewed, for ordering."""
    return _utc(lease.starts_at) if lease.starts_at else datetime.min.replace(tzinfo=UTC)


async def _leases_wanting(
    db: AsyncSession, freed: set[tuple[str, str]], *, server_id: str, group_id: Any
) -> list[Any]:
    """The active leases of the clients that held the ``freed`` names, asking
    for those same names, one per address.

    Who held a name is read from the lease rows of the address it was taken
    off, not from the address's IPAM row, which may be another client's by now:
    the latest granted row with that name. An earlier client's row stays after
    it has gone, and it did not hold the name last.

    What an address is leased to is its latest granted active lease, of any
    client: a partner that has not reported yet still lists an earlier one.
    """
    from app.models.dhcp import DHCPLease

    held = await _named_leases_at(
        db, {ip for ip, _name in freed}, server_id=server_id, group_id=group_id
    )
    holders: dict[tuple[str, str], tuple[str | None, str | None]] = {}
    for lease, name in sorted(held, key=lambda h: _granted_at(h[0]), reverse=True):
        key = (norm_ip(str(lease.ip_address)), name)
        if key in freed:
            holders.setdefault(key, _client_of(lease))
    wanted = {(client, name) for (_ip, name), client in holders.items()}
    macs = sorted({mac for (mac, _duid), _name in wanted if mac})
    duids = sorted({duid for (_mac, duid), _name in wanted if duid})
    if not (macs or duids):
        return []
    active = (
        DHCPLease.server_id.in_(_group_server_ids(server_id, group_id)),
        DHCPLease.state == "active",
        or_(DHCPLease.expires_at.is_(None), DHCPLease.expires_at > datetime.now(UTC)),
    )
    theirs = select(DHCPLease.ip_address).where(
        *active, or_(DHCPLease.mac_address.in_(macs), DHCPLease.duid.in_(duids))
    )
    res = await db.execute(
        select(DHCPLease)
        .where(*active, DHCPLease.ip_address.in_(theirs))
        .execution_options(populate_existing=True)
    )
    own = uuid.UUID(server_id)
    current: dict[str, Any] = {}
    for lease in sorted(
        res.scalars().all(),
        key=lambda le: (_granted_at(le), le.server_id == own),
        reverse=True,
    ):
        current.setdefault(norm_ip(str(lease.ip_address)), lease)
    return [
        lease
        for lease in current.values()
        if lease.hostname and (_client_of(lease), sanitize_host_label(lease.hostname)) in wanted
    ]


async def _publish_freed_names(
    db: AsyncSession,
    freed: set[tuple[str, str]],
    *,
    server_id: str,
    group_id: Any,
) -> None:
    """Offer the DDNS names a batch took off an address to the client that held
    them, at the other addresses it has a lease on (#6294).

    A client that moves is refused its own name whenever the record of its old
    address still stands when the new one is published: the agent cut its
    batches between Kea's two rows, or another client took the old address in
    the same batch and the new one was published first. Removing or renaming a
    record is the only way DDNS makes a held name free, so that is what runs
    this, after the batch's own publishes: the client's lease goes through DDNS
    again, as at its next renewal. A name anything else holds stays held, and
    one already published writes nothing.

    No lease is filtered on the name its address has now: a partner's batch may
    still be publishing it. The publish reads each row under its lock, after
    that batch. Publishing may free further names, so this repeats, a few times
    at most.
    """
    from app.services.dhcp.pull_leases import (
        _find_containing_subnet,
        _load_scope_cache,
        _load_subnet_cache,
    )
    from app.services.dns.ddns import collect_freed_names

    for _round in range(3):
        if not freed:
            return
        leases = await _leases_wanting(db, freed, server_id=server_id, group_id=group_id)
        if not leases:
            return
        subnets = await _load_subnet_cache(db)
        scope_cache = await _load_scope_cache(db, group_id)
        # Per reporting server, as ``_still_granted`` checks its current lease.
        todo: dict[str, dict[tuple[Any, str], tuple[Any, str | None]]] = {}
        grants: dict[tuple[Any, str], tuple[str | None, str | None]] = {}
        clients: dict[tuple[Any, str], tuple[str | None, str | None]] = {}
        for lease in leases:
            ip = norm_ip(str(lease.ip_address))
            subnet = _find_containing_subnet(ip, subnets, preferred_subnet_ids=set(scope_cache))
            if subnet is None:
                continue
            key = (subnet.id, ip)
            todo.setdefault(str(lease.server_id), {})[key] = (subnet, lease.hostname)
            grants[key] = (str(lease.mac_address) if lease.mac_address else None, lease.hostname)
            clients[key] = _client_of(lease)
        with collect_freed_names() as freed:
            for reporter, deferred in todo.items():
                await _publish_deferred_ddns(
                    db, deferred, server_id=reporter, grants=grants, clients=clients
                )


async def _still_theirs(
    db: AsyncSession,
    by_key: dict[tuple[Any, str], Any],
    clients: dict[tuple[Any, str], tuple[str | None, str | None]],
) -> dict[tuple[Any, str], Any]:
    """``by_key`` less the addresses whose mirror row is no longer the lease of
    the client in ``clients`` (#6294)."""
    from app.models.dhcp import DHCPLease

    ids = {uuid.UUID(row.dhcp_lease_id) for row in by_key.values() if row.dhcp_lease_id}
    if not ids:
        return {}
    res = await db.execute(
        select(DHCPLease).where(DHCPLease.id.in_(ids)).execution_options(populate_existing=True)
    )
    holders = {str(lease.id): _client_of(lease) for lease in res.scalars().all()}
    return {
        key: row
        for key, row in by_key.items()
        if holders.get(row.dhcp_lease_id or "") == clients[key]
    }


async def _still_granted(
    db: AsyncSession,
    by_key: dict[tuple[Any, str], Any],
    grants: dict[tuple[Any, str], tuple[str | None, str | None]],
    server_id: str,
) -> dict[tuple[Any, str], Any]:
    """``by_key`` less the addresses whose current active lease on this server
    no longer has the MAC and hostname a replayed grant carried."""
    from app.models.dhcp import DHCPLease

    if not by_key:
        return by_key
    res = await db.execute(
        select(DHCPLease)
        .where(
            DHCPLease.server_id == uuid.UUID(server_id),
            DHCPLease.ip_address.in_([str(r.address) for r in by_key.values()]),
            DHCPLease.state == "active",
        )
        # An address can have two until the earlier client's end arrives: the
        # current one is the latest granted, and it comes last (#6294).
        .order_by(DHCPLease.starts_at.asc().nulls_first())
        .execution_options(populate_existing=True)
    )
    current = {norm_ip(str(le.ip_address)): le for le in res.scalars().all()}
    kept = {}
    for key, row in by_key.items():
        lease = current.get(key[1])
        mac, hostname = grants[key]
        # A grant with no MAC (a v6 report before the hardware address is
        # known, #1141) names the lease by hostname alone.
        if (
            lease is not None
            and (
                not mac
                or (str(lease.mac_address).lower() if lease.mac_address else None) == mac.lower()
            )
            and lease.hostname == hostname
        ):
            kept[key] = row
    return kept


async def _drop_quiet_replays(
    db: AsyncSession,
    by_key: dict[tuple[Any, str], Any],
    deferred: dict[tuple[Any, str], tuple[Any, str | None]],
    server_id: str,
) -> dict[tuple[Any, str], Any]:
    """``by_key`` less the addresses whose DDNS would write nothing (#4438):
    the quiet-renewal test the first pass applies, so a replayed batch of
    renewals takes no zone locks. Read-only, on the rows the chunk holds."""
    from app.services.dns.ddns import DDNSReadCache, ddns_lease_writes_nothing

    if not by_key:
        return by_key
    reads = DDNSReadCache()
    await reads.prefetch_generated(db, [row.id for row in by_key.values()])
    kept = {}
    for key, row in by_key.items():
        subnet, client_hostname = deferred[key]
        try:
            quiet = await ddns_lease_writes_nothing(
                db,
                subnet=row.subnet or subnet,
                ipam_row=row,
                client_hostname=client_hostname,
                row_hostname=row.hostname,
                cache=reads,
            )
        except Exception as exc:  # noqa: BLE001
            # As the first pass: a bug in the reads is the full path.
            _reraise_if_database_gone(exc)
            logger.warning(
                "dhcp_agent_lease_ddns_check_failed",
                server=server_id,
                ip=str(row.address),
                error=str(exc),
            )
            quiet = False
        if not quiet:
            kept[key] = row
    return kept


async def _publish_deferred_ddns(
    db: AsyncSession,
    deferred: dict[tuple[Any, str], tuple[Any, str | None]],
    *,
    server_id: str,
    grants: dict[tuple[Any, str], tuple[str | None, str | None]] | None = None,
    clients: dict[tuple[Any, str], tuple[str | None, str | None]] | None = None,
) -> None:
    """Publish the DDNS of a lease-events batch's grants, after the batch's
    own transaction committed (#3816).

    Each chunk is a transaction of its own that takes the lock order the
    batch does (``app.services.lock_order``): the chunk's mirror rows by id,
    then their zones by id, then the writes, so it holds a zone row for about
    ``_DDNS_HOLD_S``, never the batch. The row is read again under its lock:
    one a later batch released and deleted, or a reservation took over,
    publishes nothing. A name that fails is logged and skipped, as it was in
    the batch: the address stays unpublished, so its next report is not a
    quiet renewal and publishes it. An agent replay of the batch is a
    duplicate by its receipt and writes nothing twice.

    ``grants`` maps each key to the (MAC, hostname) the batch's last event for
    the address granted (the batch's own publish, #4439, and the replay of a
    duplicate batch): a name is published only if this server's current lease
    for the address still carries both, read under the same locks. A later
    batch that renamed or reassigned the client (the other HA member's
    re-grant) has published it, and its publish is the authoritative one.

    A replay also skips what the first pass skipped (#4438): an address whose
    DDNS would write nothing takes no zone lock.

    ``clients`` (a freed name, #6294) maps each key to the client it is offered
    to: the address is published only while its mirror row is that client's."""
    pending = sorted(deferred, key=lambda k: (str(k[0]), k[1]))
    size = _DDNS_CHUNK_START
    try:
        while pending:
            chunk, pending = pending[:size], pending[size:]
            outcome = await _publish_ddns_chunk(db, chunk, deferred, grants, server_id, clients)
            if outcome is None:
                continue
            # Names the chunk ran out of hold before reaching go first in the next.
            pending = outcome.unreached + pending
            if outcome.published >= 3:
                per_name = max(outcome.held / outcome.published, 0.001)
                size = max(_DDNS_CHUNK_MIN, min(_DDNS_CHUNK_MAX, int(_DDNS_HOLD_S / per_name)))
    finally:
        # One wake for the whole POST, after the last chunk that committed,
        # also when a database outage ends the loop with a 503: the
        # collector's own flush drops a request that raised, and the chunks
        # that did commit would wait for the safety tick. The agents' ETag
        # compare stays the source of truth; this only says "look now".
        await flush_collected_wakes()


@dataclass
class _DDNSChunk:
    """What one DDNS chunk's transaction did: ``held`` seconds with its zone
    rows locked, over ``published`` names it ran, and the ``unreached`` keys
    it left for the next one."""

    held: float
    published: int
    unreached: list[tuple[Any, str]]


def _another_run_cures(exc: Exception) -> bool:
    """A deadlock, or a DNS server that was deleted while the chunk waited to
    queue an op for it (the foreign key of ``dns_record_op``)."""
    return getattr(getattr(exc, "orig", None), "sqlstate", None) in ("40P01", "23503")


async def _publish_ddns_chunk(
    db: AsyncSession,
    chunk: list[tuple[Any, str]],
    deferred: dict[tuple[Any, str], tuple[Any, str | None]],
    grants: dict[tuple[Any, str], tuple[str | None, str | None]] | None,
    server_id: str,
    clients: dict[tuple[Any, str], tuple[str | None, str | None]] | None = None,
    *,
    runs: int = 3,
) -> _DDNSChunk | None:
    """One chunk's transaction. Returns what it did, timed from the zone locks
    to the commit (the wait for them is the other member's hold, not ours), or
    ``None`` when it published nothing.

    A chunk that met an error another run cures (:func:`_another_run_cures`) is
    rolled back whole and starts over (#6855, #6938), ``runs`` times in all:
    the delete that won a deadlock may still be on its way to its commit when
    the second run reads the group's servers. Every run reads each address
    again under its locks, so a lease that ended meanwhile publishes nothing.
    Any other error costs the name it belongs to, and no other.

    Every zone the chunk writes has its serial bumped once for the chunk
    (``coalesced_zone_serials``), not once per name: still a higher serial
    for every chunk that changes the zone, and the agents see every op."""
    from app.services.dns.ddns import apply_ddns_for_lease
    from app.services.dns.serial import coalesced_zone_serials
    from app.services.lock_order import lock_mirror_rows

    try:
        rows = await lock_mirror_rows(db, set(chunk))
        by_key = {(r.subnet_id, norm_ip(str(r.address))): r for r in rows}
        if clients is not None:
            by_key = await _still_theirs(db, by_key, clients)
        if grants is not None:
            by_key = await _still_granted(db, by_key, grants, server_id)
            by_key = await _drop_quiet_replays(db, by_key, deferred, server_id)
        await lock_zones_for_addresses(
            db,
            publishing=[(by_key[k].subnet, by_key[k]) for k in by_key],
            ddns=True,
        )
        began = time.monotonic()
        unreached: list[tuple[Any, str]] = []
        published = 0
        order = [k for k in chunk if k in by_key]
        with coalesced_zone_serials():
            for pos, key in enumerate(order):
                if published and time.monotonic() - began >= _DDNS_HOLD_S:
                    unreached = order[pos:]
                    break
                row = by_key[key]
                subnet, client_hostname = deferred[key]
                published += 1
                try:
                    async with db.begin_nested():
                        await apply_ddns_for_lease(
                            db,
                            subnet=row.subnet or subnet,
                            ipam_row=row,
                            client_hostname=client_hostname,
                        )
                except Exception as exc:  # noqa: BLE001
                    _reraise_if_database_gone(exc)
                    if runs > 1 and _another_run_cures(exc):
                        raise
                    # Not ``row.address``: the savepoint's rollback expired the
                    # row, and loading it here ended the whole chunk (#6938).
                    logger.warning(
                        "dhcp_agent_lease_ddns_failed",
                        server=server_id,
                        ip=key[1],
                        hostname=client_hostname,
                        error=str(exc),
                    )
        await db.commit()
        if not by_key:
            return None
        return _DDNSChunk(time.monotonic() - began, published, unreached)
    except Exception as exc:  # noqa: BLE001
        await db.rollback()
        # The batch is committed but its publishes are not: the 503 has
        # the agent resend it, and the replay finishes them.
        _reraise_if_database_gone(exc)
        if runs > 1 and _another_run_cures(exc):
            logger.info("dhcp_agent_lease_ddns_chunk_again", server=server_id, error=str(exc))
            return await _publish_ddns_chunk(
                db, chunk, deferred, grants, server_id, clients, runs=runs - 1
            )
        logger.warning(
            "dhcp_agent_lease_ddns_chunk_failed",
            server=server_id,
            ips=[ip for _subnet_id, ip in chunk],
            error=str(exc),
        )
        return None


class MacSightingEntry(BaseModel):
    """One first-sighting from the agent's L2 (ARP / ND) sniffer (issue #459).

    ``ip_address`` is the sender protocol address from the ARP / ND frame —
    required, since the sighting is logged against an IPAM row.
    """

    mac_address: str
    ip_address: str


class MacSightingBatch(BaseModel):
    model_config = {"extra": "forbid"}

    sightings: list[MacSightingEntry] = Field(default_factory=list, max_length=500)
    batch_id: BatchId = None


@router.post("/mac-sightings", response_model=MacSightingsAck)
async def agent_mac_sightings(
    body: MacSightingBatch,
    db: DB,
    auth: tuple[DHCPServer, dict[str, Any]] = Depends(_auth_agent),
) -> dict[str, Any]:
    """Ingest first-sighting (mac, ip) pairs from the agent's opt-in L2 sniffer.

    arpwatch-style: a MAC seen on the wire even if it never does DHCP (static
    IP, link-local, rogue). Resolves each IP to a subnet, creates a
    ``discovered`` IPAM row if there's none yet (like the SNMP ARP path), and
    records the MAC sighting with ``source='l2_sniff'``. Genuinely-new devices
    write a ``device.first_seen`` audit row → typed event. No-op (zero writes)
    when new-device watch is off, so an agent left sniffing costs nothing
    server-side until the operator arms the feature.
    """
    from app.api.v1.dhcp._audit import write_audit
    from app.models.ipam import IPAddress
    from app.services.dhcp.pull_leases import (
        _find_containing_subnet,
        _load_scope_cache,
        _load_subnet_cache,
    )
    from app.services.feature_modules import is_module_enabled
    from app.services.ipam.discovery import record_mac_observation

    server, _ = auth
    server_id, group_id = server.id, server.server_group_id
    now = datetime.now(UTC)
    # (subnet id, normalised address) -> (address as sent, first MAC seen).
    targets: dict[tuple[Any, str], tuple[str, str]] = {}
    keyed: list[tuple[tuple[Any, str], str]] = []
    if body.sightings and await is_module_enabled(db, "security.new_device_watch"):
        subnets = await _load_subnet_cache(db)
        # #844 — prefer this server's own scoped subnets over an equal prefix
        # from an unrelated IP space (same ambiguity as the lease-event path).
        sighting_preferred = set(await _load_scope_cache(db, group_id))
        for s in body.sightings:
            subnet = _find_containing_subnet(
                s.ip_address, subnets, preferred_subnet_ids=sighting_preferred
            )
            if subnet is None:
                continue
            key = (subnet.id, norm_ip(s.ip_address))
            targets.setdefault(key, (s.ip_address, s.mac_address))
            keyed.append((key, s.mac_address))

    # #2651 — ``IPAddress.address`` decodes to IPv4Address/IPv6Address, the
    # event carries a string; normalise both sides (same as lease-events).
    at_targets = select(IPAddress).where(
        IPAddress.subnet_id.in_({subnet_id for subnet_id, _ip in targets}),
        IPAddress.address.in_(sorted({ip for _subnet_id, ip in targets})),
    )

    async def _new_row(key: tuple[Any, str]) -> IPAddress | None:
        """Insert ``key``'s ``discovered`` row, or find the one that got there
        first. ``None``: another transaction holds that one."""
        address, mac = targets[key]
        # #564 — a concurrent lease-event / Sync-DHCP writer may have
        # already committed this (subnet_id, address). Insert inside a
        # savepoint so the unique-violation self-heals into the
        # incumbent instead of poisoning the whole sightings batch.
        row, _created = await insert_ipam_mirror_row(
            db,
            IPAddress(
                subnet_id=key[0],
                address=address,
                status="discovered",
                mac_address=mac,
                last_seen_at=now,
                last_seen_method="l2_sniff",
            ),
            incumbent="skip",
        )
        return row

    # #6290 — the missing rows go in first, in a transaction of their own and
    # in the order a lease batch inserts its rows. The pass below then takes
    # every row in one id-ordered lock and holds no uncommitted address while
    # it waits. Not for a batch already ingested (#1077), and before the
    # receipt, which must commit with the sightings.
    if targets and not await batch_ingested(db, server_id=server_id, batch_id=body.batch_id):
        have = {
            (r.subnet_id, norm_ip(str(r.address)))
            for r in (await db.execute(at_targets)).scalars().all()
        }
        missing = [key for key in targets if key not in have]
        for key in sorted(missing, key=lambda k: (str(k[0]), _address_order(k[1]))):
            await _new_row(key)
        await db.commit()

    if not await claim_batch(
        db, server_id=server_id, batch_id=body.batch_id, stream="dhcp.mac_sightings"
    ):
        return duplicate_response(recorded=0, new=0)
    if not targets:
        return {"recorded": 0, "new": 0}

    # #6290 — every row, ascending id (``app.services.lock_order``), before the
    # first write: each observation below flushes the rows stamped so far.
    await lock_address_rows(
        db,
        [r.id for r in (await db.execute(at_targets)).scalars().all()],
    )
    by_key: dict[tuple[Any, str], IPAddress] = {
        (r.subnet_id, norm_ip(str(r.address))): r
        for r in (await db.execute(at_targets.execution_options(populate_existing=True)))
        .scalars()
        .all()
    }

    # (ipam_row, mac) pairs to classify.
    to_observe: list[tuple[IPAddress, str]] = []
    for key, mac in keyed:
        row = by_key.get(key)
        if row is None:  # deleted since the insert above
            row = await _new_row(key)
            if row is None:
                continue
            by_key[key] = row
        # An incumbent's status and MAC are not clobbered; the observation
        # below records the MAC either way.
        row.last_seen_at = now
        row.last_seen_method = "l2_sniff"
        to_observe.append((row, mac))

    recorded = 0
    new_count = 0
    if to_observe:
        await db.flush()
        for row, mac in to_observe:
            if row.id is None:
                continue
            try:
                result = await record_mac_observation(db, row.id, mac, source="l2_sniff")
            except Exception as exc:  # noqa: BLE001
                logger.warning(
                    "dhcp_agent_mac_sighting_failed",
                    server=str(server_id),
                    ip=str(row.address),
                    error=str(exc),
                )
                continue
            recorded += 1
            if result is not None and result.is_first_seen_new:
                new_count += 1
                write_audit(
                    db,
                    user=None,
                    action="first_seen",
                    resource_type="ip_mac_observation",
                    resource_id=f"{row.id}:{result.mac_address}",
                    resource_display=f"{row.address} ({result.mac_address})",
                    new_value={
                        "mac_address": result.mac_address,
                        "ip_address": str(row.address),
                        "source": "l2_sniff",
                        "is_randomized": result.is_randomized,
                    },
                )
    await db.commit()
    return {"recorded": recorded, "new": new_count}


def _reported_ha_state(body: HAStatusReport) -> str:
    """The HA state to store for one report.

    Kea keeps saying ``hot-standby`` / ``load-balancing`` after it has lost its
    partner and says so only in ``communication-interrupted`` (#7219), so that
    is stored as ``communications-interrupted``, which the console shows amber.
    """
    if body.state not in ("hot-standby", "load-balancing"):
        return body.state
    relationships = (body.raw or {}).get("high-availability")
    first = relationships[0] if isinstance(relationships, list) and relationships else None
    peers = first.get("ha-servers") if isinstance(first, dict) else None
    remote = peers.get("remote") if isinstance(peers, dict) else None
    if isinstance(remote, dict) and remote.get("communication-interrupted") is True:
        return "communications-interrupted"
    return body.state


def _forget_ha_state(server: DHCPServer) -> bool:
    """#3241: clear the HA state ``server`` last reported. True if it held one."""
    if server.ha_state is None and server.ha_last_heartbeat_at is None:
        return False
    server.ha_state = None
    server.ha_last_heartbeat_at = None
    return True


async def _takes_part_in_ha(db: AsyncSession, server: DHCPServer) -> bool:
    """#3241: whether ``server`` is one of its group's HA participants, by the
    rule its bundle's failover block follows (``services/dhcp/ha_members``)."""
    if server.server_group_id is None:
        return False
    group = (
        await db.execute(
            select(DHCPServerGroup)
            .where(DHCPServerGroup.id == server.server_group_id)
            .options(selectinload(DHCPServerGroup.servers))
        )
    ).scalar_one_or_none()
    if group is None:
        return False
    return any(s.id == server.id for s in kea_ha_members(group.mode, group.servers).participants)


@router.post("/ha-status")
async def agent_ha_status(
    body: HAStatusReport,
    db: DB,
    auth: tuple[DHCPServer, dict[str, Any]] = Depends(_auth_agent),
) -> dict[str, str]:
    """Update this server's Kea HA state from the agent's periodic poll.

    Idempotent — the agent is free to call this as often as it wants
    (typical cadence is every 15-30s alongside its existing heartbeat).
    Only updates the two ``ha_*`` columns on DHCPServer; never rewrites
    config or creates audit rows. Drift-free reporting is out of band
    from the config push path.

    #3241: only an HA participant's state is stored. A server that left HA
    can still send a report, read from its Kea before its agent applied the
    bundle that switches the hook off; storing it would bring back the state
    its config poll cleared, so the answer is ``not_in_ha`` and the row reads
    no HA state.
    """
    server, _ = auth
    if not await _takes_part_in_ha(db, server):
        if _forget_ha_state(server):
            await db.commit()
        return {"status": "not_in_ha"}
    server.ha_state = _reported_ha_state(body)
    server.ha_last_heartbeat_at = datetime.now(UTC)
    await db.commit()
    return {"status": "ok"}


class DHCPMetricReport(BaseModel):
    """One time-bucketed sample of Kea packet counters.

    Shape mirrors ``DNSMetricReport`` — the agent emits deltas
    computed from two consecutive ``statistic-get-all`` snapshots so
    a Kea restart (counters reset to zero) only drops one bucket on
    the floor instead of creating a spurious spike when the next
    poll's counters come in lower than the previous ones.
    """

    bucket_at: datetime
    discover: int = 0
    offer: int = 0
    request: int = 0
    ack: int = 0
    nak: int = 0
    decline: int = 0
    release: int = 0
    inform: int = 0
    # #980 — loss counters. ``None`` (the default, and what an agent older
    # than #980 sends by omission) means NOT MEASURED and is stored as NULL;
    # 0 means measured and no loss. They must not collapse together, or an
    # un-upgraded fleet reads as a fleet that has never dropped a packet.
    receive_drop: int | None = None
    socket_drop: int | None = None
    # #2889 — requests evicted from Kea's packet queue. Same NULL rule.
    queue_evicted: int | None = None
    batch_id: BatchId = None


@router.post("/metrics", response_model=DHCPMetricsAck)
async def agent_metrics(
    body: DHCPMetricReport,
    db: DB,
    auth: tuple[DHCPServer, dict[str, Any]] = Depends(_auth_agent),
) -> dict[str, Any]:
    """Ingest one sample row, accumulating into ``(server_id, bucket_at)``.

    A second report for a bucket that already exists is ADDED to it rather
    than replacing it, because these are counter *deltas* over disjoint
    intervals and two of them landing in one bucket are two things that both
    happened. Replacing was the original behaviour and it silently discarded
    a poll: the agent floors ``bucket_at`` to the minute while its own
    interval is 60 s ± 3 s of jitter, so a tick early in a minute followed by
    a 57-59 s gap puts two genuinely different deltas in the same bucket —
    roughly one bucket in forty. Harmless-looking on a traffic chart, and
    exactly wrong for the #980 loss counters, where the discarded minute is
    the one an operator is looking for.

    Accumulating means a retried body must not be counted twice, and since
    #1077 agents DO retry: a failed POST is spooled to disk and replayed on
    reconnect. The replay carries the same ``batch_id`` and is answered as a
    duplicate before anything is added — the idempotency key this docstring
    used to say a future retry would need. A body without ``batch_id`` (an
    agent older than #1077, which never retries) accumulates unconditionally.
    """
    server, _ = auth
    if not await claim_batch(
        db, server_id=server.id, batch_id=body.batch_id, stream="dhcp.metrics"
    ):
        return duplicate_response()
    counters: dict[str, int | None] = {
        "discover": max(0, body.discover),
        "offer": max(0, body.offer),
        "request": max(0, body.request),
        "ack": max(0, body.ack),
        "nak": max(0, body.nak),
        "decline": max(0, body.decline),
        "release": max(0, body.release),
        "inform": max(0, body.inform),
        # #980: nullable. None must be stored as NULL (not measured) and must
        # not be clamped to 0 by the max() above. UNKNOWN + n = n: one poll
        # failing to measure does not erase what its neighbour in the same
        # bucket did measure. Only two unmeasured polls leave it unmeasured.
        "receive_drop": None if body.receive_drop is None else max(0, body.receive_drop),
        "socket_drop": None if body.socket_drop is None else max(0, body.socket_drop),
        "queue_evicted": None if body.queue_evicted is None else max(0, body.queue_evicted),
    }
    await add_counters(
        db, DHCPMetricSample, server_id=server.id, bucket_at=body.bucket_at, counters=counters
    )
    await db.commit()
    return {"status": "ok", "duplicate": False}


@router.post("/ops/{op_id}/ack")
async def agent_ops_ack(
    op_id: uuid.UUID,
    body: dict[str, Any],
    db: DB,
    auth: tuple[DHCPServer, dict[str, Any]] = Depends(_auth_agent),
) -> dict[str, str]:
    server, _ = auth
    op = await db.get(DHCPConfigOp, op_id)
    if op is None or op.server_id != server.id:
        raise HTTPException(status_code=404, detail="Op not found")
    result = body.get("result", "error")
    op.status = "acked" if result == "ok" else "failed"
    op.error_msg = body.get("message")
    op.acked_at = datetime.now(UTC)
    await db.commit()
    return {"status": "ok"}


# ── Activity log ingestion ───────────────────────────────────────────


class DHCPLogBatch(BaseModel):
    """Batch of raw ``kea-dhcp4`` log lines pushed by the agent.

    Same shape as the DNS query log batch. The agent tails Kea's
    file output (we configure a file ``output_options`` in the
    rendered ``kea-dhcp4.conf`` so the lines are tail-able), batches
    them, and POSTs every few seconds. Replays are deduplicated per batch
    by ``batch_id`` (#1077).
    """

    lines: list[str]
    batch_id: BatchId = None


@router.post("/log-entries", response_model=DHCPLogAck)
async def agent_log_entries(
    body: DHCPLogBatch,
    db: DB,
    auth: tuple[DHCPServer, dict[str, Any]] = Depends(_auth_agent),
) -> dict[str, Any]:
    """Ingest a batch of Kea log lines from the agent.

    Capped at 1000 lines per request. The parser tolerates lines it
    can't fully match — they still get inserted with the raw text
    preserved so the UI shows everything Kea emitted.

    Lines whose own timestamp is older than the activity-log retention
    window are counted as ``expired`` and not inserted (#1077): a replayed
    outage backlog would otherwise write rows the nightly prune deletes on
    its next run. A line with no parseable timestamp is stamped with the
    arrival time by the parser, so it is never expired.
    """
    from app.services.logs.kea_parser import parse_kea_line  # noqa: PLC0415

    server, _ = auth
    if not await claim_batch(
        db, server_id=server.id, batch_id=body.batch_id, stream=DHCP_LOG_STREAM
    ):
        return duplicate_response(inserted=0)
    capped = body.lines[:1000]
    dropped = max(0, len(body.lines) - len(capped))
    now = datetime.now(UTC)
    expired_cutoff = now - timedelta(hours=await log_retention_hours(db))
    inserted = 0
    expired = 0
    new_rows: list[DHCPLogEntry] = []
    for raw in capped:
        parsed = parse_kea_line(raw, fallback_ts=now)
        if parsed is None:
            continue
        if parsed.ts < expired_cutoff:
            expired += 1
            continue
        row = DHCPLogEntry(
            server_id=server.id,
            server_name=server.name,
            ts=parsed.ts,
            severity=parsed.severity,
            code=parsed.code,
            mac_address=parsed.mac_address,
            ip_address=parsed.ip_address,
            transaction_id=parsed.transaction_id,
            raw=parsed.raw,
        )
        db.add(row)
        new_rows.append(row)
        inserted += 1
    # Built before the commit expires the rows; forwarded after it (#4545).
    stream_events = (
        [log_stream_forward.dhcp_event(r, server.server_group_id) for r in new_rows]
        if new_rows and log_stream_forward.wants(log_stream_forward.DHCP_ACTIVITY_LOG)
        else []
    )
    await db.commit()
    log_stream_forward.submit(stream_events)
    return {"status": "ok", "inserted": inserted, "dropped": dropped, "expired": expired}


# ── DHCP fingerprint ingestion (Phase 2 device profiling) ─────────────


@router.post("/dhcp-fingerprints", response_model=DHCPFingerprintsAck)
async def agent_dhcp_fingerprints(
    body: DHCPFingerprintBatch,
    db: DB,
    auth: tuple[DHCPServer, dict[str, Any]] = Depends(_auth_agent),
) -> dict[str, Any]:
    """Bulk fingerprint upsert from the agent's scapy sniffer.

    Capped at 500 entries per request so a misbehaving agent can't
    OOM us. For each fingerprint we either create a new
    ``dhcp_fingerprint`` row or refresh ``last_seen_at`` on the
    existing one. Fresh / signature-changed rows enqueue a Celery
    task that does the slow part (fingerbank lookup +
    ``IPAddress.device_*`` stamping) so the agent's POST returns
    fast.

    No audit row written — fingerprint observations are too
    high-volume to land in the audit log; the agent generates one
    per DISCOVER/REQUEST per device. Operator-triggered actions
    against this surface DO write audit (see the IPAM router's
    fingerprint endpoints).
    """
    from app.services.profiling.passive import upsert_fingerprint

    server, _ = auth
    if not await claim_batch(
        db, server_id=server.id, batch_id=body.batch_id, stream="dhcp.fingerprints"
    ):
        return duplicate_response(upserted=0, dropped=0, enqueued=0)
    capped = body.fingerprints[:500]
    dropped = max(0, len(body.fingerprints) - len(capped))
    upserted = 0
    enqueue_macs: list[str] = []
    for fp in capped:
        try:
            _, signature_changed = await upsert_fingerprint(
                db,
                mac_address=fp.mac_address,
                option_55=fp.option_55,
                option_60=fp.option_60,
                option_77=fp.option_77,
                client_id=fp.client_id,
            )
        except Exception as exc:  # noqa: BLE001
            # One bad row shouldn't kill the batch — log + skip.
            logger.warning(
                "dhcp_fingerprint_upsert_failed",
                server=str(server.id),
                mac=fp.mac_address,
                error=str(exc),
            )
            continue
        upserted += 1
        if signature_changed:
            enqueue_macs.append(fp.mac_address)

    await db.commit()

    # Dispatch Celery tasks for fresh / changed fingerprints. Lazy
    # import to avoid pulling Celery into the request import graph
    # for every other endpoint in this module.
    if enqueue_macs:
        try:
            from app.tasks.dhcp_fingerprint import lookup_fingerprint_task

            for mac in enqueue_macs:
                # Carry the reporting server so the IP stamp stays in the
                # spaces it serves (#2577).
                await dispatch(lookup_fingerprint_task, mac, str(server.id))
        except Exception as exc:  # noqa: BLE001
            logger.warning(
                "dhcp_fingerprint_dispatch_failed",
                server=str(server.id),
                count=len(enqueue_macs),
                error=str(exc),
            )

    return {
        "upserted": upserted,
        "dropped": dropped,
        "enqueued": len(enqueue_macs),
    }


@router.post("/dhcp-offers", response_model=DHCPOffersAck)
async def agent_dhcp_offers(
    body: DHCPOfferBatch,
    db: DB,
    auth: tuple[DHCPServer, dict[str, Any]] = Depends(_auth_agent),
) -> dict[str, Any]:
    """Ingest observed DHCP OFFERs from the agent's rogue-detection probe (#370).

    The agent broadcasts a DISCOVER and ships every OFFER it gets back; we
    classify each responder against the group's known DHCP servers + the
    operator allowlist and upsert a ``dhcp_observed_responder`` row. The
    ``rogue_dhcp`` alert fires on rows that classify ``rogue``. Capped at 200
    offers per request. No audit row — observations are high-volume telemetry.
    """
    from app.services.dhcp.rogue_detection import ObservedOffer, record_offers

    server, _ = auth
    if not await claim_batch(db, server_id=server.id, batch_id=body.batch_id, stream="dhcp.offers"):
        return duplicate_response()
    capped = body.offers[:200]
    offers = [
        ObservedOffer(
            server_identifier=o.server_identifier,
            source_ip=o.source_ip,
            source_mac=o.source_mac,
            giaddr=o.giaddr,
            offered_ip=o.offered_ip,
        )
        for o in capped
    ]
    counts = await record_offers(db, server, offers)
    return counts


@router.post("/ra-observations", response_model=RAObservationsAck)
async def agent_ra_observations(
    body: RAObservationBatch,
    db: DB,
    auth: tuple[DHCPServer, dict[str, Any]] = Depends(_auth_agent),
) -> dict[str, Any]:
    """Ingest observed IPv6 Router Advertisements from the agent's RA sniffer (#524).

    The agent's opt-in passive sniffer ships every ICMPv6 type-134 RA it sees;
    we classify each source router against the group's expected-router allowlist
    and upsert a ``ra_observed_router`` row. The ``rogue_ra`` alert fires on rows
    that classify ``rogue``. No-op (zero writes) when the RA module is off, so an
    agent left sniffing costs nothing server-side until the operator opts in.
    Capped at 200 observations per request. No audit row — high-volume telemetry.
    """
    from app.services.dhcp.ra_detection import ObservedRA, record_observations
    from app.services.feature_modules import is_module_enabled

    server, _ = auth
    if not await claim_batch(
        db, server_id=server.id, batch_id=body.batch_id, stream="dhcp.ra_observations"
    ):
        return duplicate_response()
    if not body.observations:
        return {"expected": 0, "acknowledged": 0, "rogue": 0, "skipped": 0}
    if not await is_module_enabled(db, "ipv6.router_advertisements"):
        return {"expected": 0, "acknowledged": 0, "rogue": 0, "skipped": 0}

    observations = [
        ObservedRA(
            source_ip=o.source_ip,
            source_mac=o.source_mac,
            prefixes=list(o.prefixes or []),
            managed_flag=o.managed_flag,
            other_flag=o.other_flag,
            router_lifetime=o.router_lifetime,
            iface=o.iface,
        )
        for o in body.observations[:200]
    ]
    counts = await record_observations(db, server, observations)
    return counts


@router.post("/discover-rates", response_model=DiscoverRatesAck)
async def agent_discover_rates(
    body: DiscoverRateBatch,
    db: DB,
    auth: tuple[DHCPServer, dict[str, Any]] = Depends(_auth_agent),
) -> dict[str, Any]:
    """Ingest the DISCOVER-rate readings from the agent's DISCOVER watch (#4737).

    The agent ships, once a window, the client MACs and relays whose DISCOVER
    count cleared its floor. We keep the latest reading per source; the
    ``dhcp_discover_flood`` alert reads them. An agent that never sends this
    (older, or the watch not enabled) leaves the table empty and the rule with
    nothing to fire on. Capped at 500 clients and 200 relays per request. No
    audit row -- high-volume telemetry.
    """
    from app.services.dhcp.discover_rates import (  # noqa: PLC0415
        ClientReading,
        RelayReading,
        record_rates,
    )

    server, _ = auth
    if not await claim_batch(
        db, server_id=server.id, batch_id=body.batch_id, stream="dhcp.discover_rates"
    ):
        return duplicate_response()
    window_end = body.window_end or datetime.now(UTC)
    if window_end.tzinfo is None:
        window_end = window_end.replace(tzinfo=UTC)
    counts = await record_rates(
        db,
        server,
        window_seconds=body.window_seconds,
        window_end=window_end,
        clients=[ClientReading(c.mac, c.discovers, c.giaddr) for c in body.clients],
        relays=[RelayReading(r.giaddr, r.discovers, r.distinct_macs) for r in body.relays],
    )
    # ``get_db`` never commits and ``record_rates`` / ``claim_batch`` do not
    # either: without this the 200 below is a lie and the batch is rolled back
    # when the session closes (the table stays empty, the alert never fires).
    await db.commit()
    return counts
