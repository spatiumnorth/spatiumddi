"""DNS agent endpoints: register, heartbeat, config long-poll, record-ops, ops/ack.

See docs/deployment/DNS_AGENT.md §§2-5 for the full protocol.
"""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import json
import os
import time
import uuid
import zlib
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

import structlog
from fastapi import APIRouter, Depends, Header, HTTPException, Request, Response, status
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import delete as sa_delete
from sqlalchemy import func, not_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import DB
from app.api.pre_body_auth import PreBodyAuthRoute, header_auth
from app.config import settings
from app.core.agent_wake import (
    WAKE_TICK_SECONDS,
    WakeResult,
    collecting_wakes,
    dns_server_channel,
    dns_wake_channels,
    publish_wake,
    wake_subscription,
)
from app.core.denial_audit import AgentAuthRefused
from app.core.dns_names import validate_hostname
from app.core.http_etag import etag_matches, format_etag
from app.core.jwt_compat import JWTError
from app.core.redis_client import ANSWER_TIMEOUT_SECONDS, make_async_redis
from app.core.versions import is_installed_target
from app.drivers.dns import get_driver as get_dns_driver
from app.drivers.dns import is_agentless
from app.metrics import (
    AGENT_BUNDLE_INLINE_FAILURES,
    AGENT_BUNDLE_INLINE_RENDERS,
    AGENT_BUNDLE_SERVED,
)
from app.models.audit import AuditLog
from app.models.dns import (
    DNSAgentBundle,
    DNSKey,
    DNSRecordOp,
    DNSSecondaryZoneState,
    DNSServer,
    DNSServerGroup,
    DNSServerRuntimeState,
    DNSServerZoneState,
    DNSView,
    DNSZone,
)
from app.models.dns_rpz_hit import DNSRPZHit
from app.models.dns_zone_transfer import DNSZoneTransferEvent
from app.models.logs import DNSQueryLogEntry
from app.models.metrics import DNSMetricSample
from app.services import log_stream_forward
from app.services.agent_hold import held_for_approval
from app.services.agent_psk import (
    AGENT_KEY_ID_HEADER,
    key_id,
    reported_key_id,
    require_bootstrap_key,
)
from app.services.agents.config_apply import apply_reported_status
from app.services.agents.container_oom import (
    container_oom_kill,
    effective_daemon_report,
    fresh_role_health,
)
from app.services.agents.daemon_state import apply_reported_daemon_state
from app.services.agents.ingest_receipt import (
    QUERY_LOG_STREAM,
    BatchId,
    IngestAck,
    claim_batch,
    duplicate_response,
)
from app.services.agents.instance_ownership import (
    end_duplicate_episode,
    engine_switch_of,
    forget_goodbye,
    held_fingerprint,
    lock_agent_name,
    name_in_use_response,
    note_goodbye,
    refuse_name_takeover,
    refused_elsewhere,
    said_goodbye,
)
from app.services.agents.memory_status import apply_reported_memory
from app.services.agents.metric_samples import add_counters
from app.services.agents.server_gone import refresh_agent_server
from app.services.agents.spool_status import apply_reported_spool
from app.services.appliance.ownership import (
    owning_appliance_for_dns_agent,
    owning_appliance_for_dns_server,
)
from app.services.audit_chain import lock_audit_chain
from app.services.dns import agent_bundle_store as bundle_store
from app.services.dns import dnssec_signers
from app.services.dns.agent_bundle_render import render_and_store
from app.services.dns.agent_bundle_store import RENDERED_BY_API, encode_body
from app.services.dns.agent_config import page_pending_ops
from app.services.dns.agent_instance import (
    claim_poll,
    is_displaced,
    is_refused,
    refuse_registration,
)
from app.services.dns.agent_token import (
    hash_token,
    mint_agent_token,
    needs_rotation,
    verify_agent_token,
)
from app.services.dns.blocklist_pack import renders_packed_blocklists
from app.services.dns.bundle_dirty import enqueue_renders, mark_bundles_dirty
from app.services.dns.dnstap import lacks_dnstap
from app.services.dns.new_object_defaults import add_group_with_defaults
from app.services.dns.query_log_sampling import (
    ALWAYS_KEPT_RCODES,
    QueryLogCounters,
    store_counters,
)
from app.services.dns.record_ops import (
    ack_op,
    apply_acks,
    lock_heartbeat_ops,
    reassert_after_retried_deletes,
    reset_unacknowledged_ops,
    return_ops_dispatched_elsewhere,
    stale_in_flight_ids,
)
from app.services.dns.row_locks import (
    lock_op_ids,
    lock_server_key_share,
    lock_zone_state_rows,
)
from app.services.dns.secondary_health import SECONDARY_ZONE_TYPES
from app.services.dns.server_move import (
    CATALOG_UNSUPPORTED_DRIVERS,
    group_record_types_refusal,
    group_view_names,
    views_unsupported_drivers,
)
from app.services.dns.server_resync import awaits_restored_zones, resync_stamp
from app.services.dns.soa_timers import (
    AGENT_FEATURES_HEADER,
    reconcile_soa_timers,
    renders_soa_timers,
    reports_served_serials,
)
from app.services.dns.tsig import ensure_group_tsig_key, transfer_view_name, zone_holding_views
from app.services.dns.tsig_algorithms import UNSUPPORTED_TSIG_ALGORITHMS, group_key_refusal
from app.services.dns.zone_statistics import record_zone_samples
from app.services.feature_modules import is_module_enabled
from app.services.lock_order import lock_zone_rows
from app.tasks.prune_logs import log_retention_hours

if TYPE_CHECKING:
    from app.services.logs.bind9_parser import ParsedTransferLine

logger = structlog.get_logger(__name__)

#: How far above the later of the zone's ``last_serial`` and today's
#: ``YYYYMMDD00`` a PowerDNS-reported serial may be adopted (#1968): one year
#: in ``YYYYMMDDNN`` terms.
_SERIAL_ADOPT_HEADROOM = 1_000_000
#: Never adopt into the last stretch of the signed 32-bit ``last_serial``
#: column, so the bump that follows cannot overflow it.
_SERIAL_ADOPT_MAX = 2**31 - 1 - _SERIAL_ADOPT_HEADROOM
# Every body route here checks the agent's credential from the headers
# before the body is read: ``/ingested-records`` takes up to 64 MiB
# (``app.core.body_limit``), and the batch routes take several MiB.
router = APIRouter(prefix="/agents", tags=["dns-agents"], route_class=PreBodyAuthRoute)

LONGPOLL_TIMEOUT_SECONDS = int(os.environ.get("DNS_AGENT_LONGPOLL_TIMEOUT", "30"))
LONGPOLL_POLL_INTERVAL = 2.0


# ── Schemas ────────────────────────────────────────────────────────────────────


# #1567 — drivers an agent binary can actually serve. The full driver
# registry also names agentless drivers (windows_dns, the cloud
# providers, technitium_api) that the operator API accepts but no agent
# can register as; the supervisor's driver selection raises on anything
# outside this set, so accepting it here only wrote a junk ``active``
# server row before the agent crash-looped.
AGENT_CAPABLE_DRIVERS = frozenset({"bind9", "powerdns", "technitium"})


class AgentRegisterRequestV2(BaseModel):
    # Bounds mirror the columns these land in (DNSServer.name/host 255,
    # .driver 50, .agent_fingerprint 128, DNSServerGroup.name 255) — an
    # over-length value used to reach asyncpg and surface as 500 instead
    # of the 422 it is.
    hostname: str = Field(max_length=255)
    driver: str = Field(default="bind9", max_length=50)
    roles: list[str] = ["authoritative"]
    version: str | None = Field(default=None, max_length=64)
    group_name: str | None = Field(default=None, max_length=255)
    fingerprint: str = Field(max_length=128)
    agent_id: str | None = None  # persisted UUID from previous runs
    # #3757 — a resolvable form of ``hostname`` the control plane reads zones
    # back from (the chart sends the pod's headless-Service FQDN). Optional:
    # an older agent sends none and the row keeps its host (new rows use
    # hostname). Vetted by ``_agent_reported_host``, which ignores rather than
    # refuses a value it will not store: a refused agent re-bootstraps in a loop.
    host: str | None = Field(default=None, max_length=255)

    @field_validator("driver")
    @classmethod
    def validate_driver(cls, v: str) -> str:
        if v not in AGENT_CAPABLE_DRIVERS:
            raise ValueError(
                f"driver must be one of {sorted(AGENT_CAPABLE_DRIVERS)} " "for agent registration"
            )
        return v


def _agent_reported_host(body: AgentRegisterRequestV2) -> str | None:
    """The ``host`` an agent sent, if registration may store it (#3757).

    Only the agent's own name, or a qualified form of it (``<hostname>.<...>``,
    which is what a StatefulSet pod's DNS name is), and only a legal host name.
    Anything else is ignored with a warning, never refused: the agent's PSK
    already lets it pick ``hostname`` freely, so this keeps ``host`` from
    becoming a second, unrelated address the control plane would dial with the
    group's TSIG key (an IP literal, another service's name).
    """
    raw = (body.host or "").strip()
    if not raw:
        return None
    own = body.hostname.strip().rstrip(".").lower()
    low = raw.rstrip(".").lower()
    reason: str | None = None
    if not own or not (low == own or low.startswith(own + ".")):
        reason = "not a qualified form of the agent's hostname"
    else:
        try:
            return validate_hostname(raw, field="host")
        except ValueError as exc:
            reason = str(exc)
    logger.warning(
        "dns_agent_host_ignored",
        hostname=body.hostname,
        host=raw,
        reason=reason,
        issue="#3757",
    )
    return None


def _host_is_registration_default(host: str | None, names: set[str]) -> bool:
    """Whether ``host`` is still what registration itself wrote (#3757): empty,
    one of the server's names, or a qualified form of one. Anything else is an
    operator's edit, which a re-registration must not overwrite."""
    low = (host or "").strip().rstrip(".").lower()
    if not low:
        return True
    return any(n and (low == n or low.startswith(n + ".")) for n in names)


# #2078 — every DNS agent released before this fix registered with this
# literal, whatever build it ran (its heartbeat already sent the real stamp).
# It names no build, so it is treated as "not reported": stored, it would show
# a version the agent does not run until the next heartbeat corrected it.
_UNSTAMPED_REGISTER_VERSION = "2026.04.14.1"


def _reported_agent_version(version: str | None) -> str | None:
    if not version or version == _UNSTAMPED_REGISTER_VERSION:
        return None
    return version


class AgentRegisterResponseV2(BaseModel):
    server_id: str
    agent_id: str
    agent_token: str
    token_expires_at: datetime
    config_etag: str | None
    pending_approval: bool
    # #3757 — the row's stored host after this registration. Its presence tells
    # the agent this control plane read the ``host`` it sent (a release before
    # #3757 ignores the field and answers without it); its value may differ from
    # what was sent when an operator edit or the vetting rule kept the row's own.
    host: str | None = None


class AgentHeartbeatRequest(BaseModel):
    # #430 (D4) — reject a wrong-envelope heartbeat loudly instead of
    # validating into an all-default body (ops_ack=[] → ACK loop runs 0× →
    # 200 → agent clears its ACK buffer). The model is a strict superset of
    # what the DNS agent sends (the slot/deployment fields below are still
    # accepted from pre-Wave-C1 agents), so forbid is backward-compatible.
    model_config = ConfigDict(extra="forbid")

    # Bounded to the column (String(64)); the heartbeat is the OTHER route
    # the same value arrives by, and leaving it unbounded here would let
    # an over-length version in through the side door that register now
    # rejects at the field.
    agent_version: str | None = Field(default=None, max_length=64)
    # #638 — running DNS daemon version, e.g. "5.0.5" / "9.20.26". MUST be
    # declared here: this model is extra="forbid", so an undeclared field would
    # 422 every heartbeat from a current agent.
    daemon_version: str | None = None
    daemon: dict[str, Any] = {}
    # #882 — the agent's last config-apply verdict:
    # ``{status, etag, failed_etag, phase, error}``. Kept as a loose dict
    # rather than a strict model because a pre-#882 agent sends ``{}`` and
    # a NEWER agent may send fields this control plane predates — both must
    # keep heartbeating. ``apply_reported_status`` validates what it reads.
    config: dict[str, Any] = {}
    # #1077 — the agent's durable push spool (``SpoolManager.status()``):
    # bytes / entries queued, oldest entry, cumulative trim counters and a
    # per-stream breakdown. Loose dict at the edge for the same reason as
    # ``config``; ``apply_reported_spool`` validates it against
    # ``SpoolStatus`` and ignores (with a log line) a malformed report rather
    # than 422-ing the heartbeat. Absent (None) on a pre-#1077 agent, which
    # leaves the stored value untouched.
    spool: dict[str, Any] | None = None
    # #3551 — the agent container's cgroup memory limit in bytes; null when
    # the container has none. Absent on an older agent, which leaves the
    # stored value untouched (an explicit null clears it).
    memory_limit_bytes: int | None = Field(default=None, ge=0)
    # #4193 — the agent's actual memory use: container used / peak / limit and
    # the daemon's and the agent's RSS. Loose dict at the edge like ``spool``:
    # ``apply_reported_memory`` validates it and ignores a malformed report
    # rather than 422-ing the heartbeat. Absent on an older agent, which
    # clears the stored report.
    memory: dict[str, Any] | None = None
    # Bound the ACK list so a malformed/hostile heartbeat can't pin memory.
    ops_ack: list[dict[str, Any]] = Field(default_factory=list, max_length=5000)
    # Cumulative failed APPLY ATTEMPTS since the agent started, retries
    # included. Accepted and deliberately not stored (#1232): it cannot say
    # which op failed or whether a retry then succeeded. The op rows are the
    # record — ``failed`` ops raise ``dns_record_op_failed``.
    failed_ops_count: int = 0
    disk_free_bytes: int | None = None
    # #430 (D6) — deprecated: serial convergence is reported via the
    # dedicated /zone-state endpoint. The current agent no longer sends this;
    # retained (default {}) so pre-#430 agents still validate under forbid.
    zone_serials: dict[str, int] = {}
    # Phase 8f-2 — agent reports its slot state + deployment environment.
    # All optional so older agents that haven't been upgraded keep
    # heartbeating without a 422. Server-side fills the matching
    # ``dns_server`` columns when present.
    deployment_kind: str | None = None
    installed_appliance_version: str | None = None
    current_slot: str | None = None
    durable_default: str | None = None
    is_trial_boot: bool | None = None
    last_upgrade_state: str | None = None
    last_upgrade_state_at: datetime | None = None


class AgentHeartbeatResponseV2(BaseModel):
    server_id: str
    status: str
    acknowledged_at: datetime
    rotated_token: str | None = None
    rotated_expires_at: datetime | None = None


#: #2042 — the per-process id a DNS agent sends on every config poll (and,
#: since #2219, heartbeat and registration). A new value for a server means a
#: new agent process; see ``agent_config_longpoll``.
AGENT_INSTANCE_HEADER = "X-Spatium-Agent-Instance"


# ── Auth dependencies ──────────────────────────────────────────────────────────


async def _bootstrap_key_from_headers(request: Request, db: DB) -> None:
    """:func:`_require_bootstrap_key`, run before the body is read."""
    await require_bootstrap_key(db, "dns", request.headers.get("X-DNS-Agent-Key"))


@header_auth(_bootstrap_key_from_headers)
async def _require_bootstrap_key(
    db: DB,
    x_dns_agent_key: str | None = Header(default=None, alias="X-DNS-Agent-Key"),
) -> str:
    # #4738 — the configured key, or the previous one while an overlap is open.
    return await require_bootstrap_key(db, "dns", x_dns_agent_key)


async def _any_agent_from_headers(request: Request, db: DB) -> None:
    """:func:`_auth_any_agent`, run before the body is read."""
    await _agent_from_authorization(db, request.headers.get("authorization"))


@header_auth(_any_agent_from_headers)
async def _auth_any_agent(
    db: DB,
    authorization: str | None = Header(default=None),
) -> tuple[DNSServer, dict[str, Any]]:
    """Verify the Bearer agent_token, return (server, jwt_payload).

    Takes a server still waiting for approval too: only for the config poll
    and the heartbeat. Every other agent route uses :func:`_auth_agent`.
    """
    return await _agent_from_authorization(db, authorization)


def _refuse_held(auth: tuple[DNSServer, dict[str, Any]]) -> tuple[DNSServer, dict[str, Any]]:
    if auth[0].pending_approval:
        raise held_for_approval()
    return auth


async def _agent_from_headers(request: Request, db: DB) -> None:
    """:func:`_auth_agent`, run before the body is read."""
    _refuse_held(await _agent_from_authorization(db, request.headers.get("authorization")))


@header_auth(_agent_from_headers)
async def _auth_agent(
    db: DB,
    authorization: str | None = Header(default=None),
) -> tuple[DNSServer, dict[str, Any]]:
    """:func:`_auth_any_agent`, and the server is approved
    (:mod:`app.services.agent_hold`)."""
    return _refuse_held(await _agent_from_authorization(db, authorization))


async def _agent_from_authorization(
    db: AsyncSession, authorization: str | None
) -> tuple[DNSServer, dict[str, Any]]:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise AgentAuthRefused(401, "Missing Bearer token", agent="dns", reason="missing_token")
    token = authorization.split(None, 1)[1].strip()
    try:
        payload = verify_agent_token(token)
    except JWTError as e:
        raise AgentAuthRefused(
            401, f"Invalid token: {e}", agent="dns", reason="invalid_token"
        ) from e
    server_id = payload.get("sub")
    if not server_id:
        raise AgentAuthRefused(401, "Token missing subject", agent="dns", reason="no_subject")
    server = await db.get(DNSServer, uuid.UUID(server_id))
    if server is None or server.removing_at is not None:
        # A server being deleted (#4173) answers like a gone one: 404 is what
        # makes an agent discard its token, and its re-register is refused (409).
        raise AgentAuthRefused(
            404,
            "Server not found",
            agent="dns",
            reason="server_gone",
            subject_id=server_id,
            proven=True,
        )
    # Defence-in-depth: verify hash match if we have one stored
    if server.agent_jwt_hash and server.agent_jwt_hash != hash_token(token):
        # Token rotated out — reject stale one
        raise AgentAuthRefused(
            401,
            "Stale token",
            agent="dns",
            reason="stale_token",
            subject_id=server.id,
            proven=True,
        )
    return server, payload


async def _set_packed_blocklists(db: AsyncSession, server: DNSServer, features: str | None) -> None:
    """Record whether the agent reads packed blocklist entries (#4040), and
    re-render the server's stored bundle when that changes: the shape is part
    of the body, and an agent rolled back to a release that cannot read it
    must not be served the packed one."""
    packed = renders_packed_blocklists(features)
    if server.agent_renders_packed_blocklists == packed:
        return
    server.agent_renders_packed_blocklists = packed
    await mark_bundles_dirty(db, server_ids=[server.id])


async def _switch_soa_timers(db: AsyncSession, group_id: uuid.UUID) -> None:
    """#1171 — after an agent says what it renders, bring its group's SOA
    timers in line, in a transaction of its own (the caller's has committed).

    Never fails the request: register and heartbeat carry the agent's token
    and op acks, and the next heartbeat of any agent in the group retries the
    switch. The rollback expires every instance in the session, so the caller
    must have read what it returns before calling this.
    """
    try:
        if await reconcile_soa_timers(db, group_id) is not None:
            await db.commit()
    except Exception:  # noqa: BLE001 — see the docstring
        await db.rollback()
        logger.exception("dns_group_soa_timers_failed", group_id=str(group_id))


async def _warn_if_second_signer(db: DB, group: DNSServerGroup, server: DNSServer) -> None:
    """#1762 — an agent that auto-registers (``AGENT_GROUP``) into a group
    that already has a signer and holds signed zones becomes a second
    independent signer. Registration is not refused: that would leave the
    agent re-bootstrapping forever with no row an operator can act on. There
    is also no safe "register but don't sign" mode — a server serving the
    zone unsigned under the parent's DS is just as bogus as one signing with
    its own keys. So the row is created and the hazard is made loud: a
    warning log, an audit row, the zone's ``dnssec_multi_signer`` flag (UI
    badge + DNSSEC card) and the default-on ``dnssec_multi_signer`` alert.
    """
    if server.driver not in dnssec_signers.PER_SERVER_SIGNING_DRIVERS:
        return
    n = await dnssec_signers.signing_server_count(db, group.id)
    if n < 2:
        return
    signed = await dnssec_signers.signed_zone_count(db, group.id)
    if not signed:
        return
    message = dnssec_signers.register_warning_message(group.name, server.name, signed, n)
    logger.warning(
        "dns_agent_registered_into_signed_group",
        group_id=str(group.id),
        server_id=str(server.id),
        signed_zones=signed,
        signing_servers=n,
    )
    db.add(
        AuditLog(
            user_display_name="system:dns-agent",
            auth_source="system",
            action="dns.agent.register.dnssec_multi_signer",
            resource_type="dns_server",
            resource_id=str(server.id),
            resource_display=server.name,
            new_value={
                "group_id": str(group.id),
                "signed_zones": signed,
                "signing_servers": n,
                "warning": message,
            },
            result="success",
        )
    )


# ── Endpoints ──────────────────────────────────────────────────────────────────


@router.post(
    "/register",
    response_model=AgentRegisterResponseV2,
    responses={
        409: {
            "description": (
                "#2219 — another live agent process owns this server identity; "
                "this one is its refused duplicate, or (#7220) another agent "
                "under this server name was heard from within the last minute "
                "(header X-Spatium-Duplicate-Agent-Instance). No token is minted."
            )
        }
    },
)
async def agent_register(
    request: Request,
    body: AgentRegisterRequestV2,
    db: DB,
    _psk: str = Depends(_require_bootstrap_key),
    # #1171 — what the agent renders (``soa-timers``: each zone's own SOA
    # timers). A header so an older control plane ignores it.
    agent_features: str | None = Header(default=None, alias=AGENT_FEATURES_HEADER),
    # #2219 — the registering process, as on its polls and heartbeats.
    agent_instance: str | None = Header(default=None, alias=AGENT_INSTANCE_HEADER),
) -> AgentRegisterResponseV2 | JSONResponse:
    """Bootstrap registration: PSK-authenticated; returns a per-server JWT."""
    # #4677 — not while a restore is replaying: the fingerprint compared below
    # would be the archive's (see dhcp/agents.py).
    from app.core.restore_gate import defer_if_restoring  # noqa: PLC0415

    await defer_if_restoring(db, "registration")
    # #1068 — see the matching guard in dhcp/agents.py. Registration is
    # the one agent call that creates a server row, so without this an
    # agent re-registers moments after the operator empties DNS and
    # disables the module, stranding a live server behind a 404 surface.
    # 403, never 404: a 404 is the signal that makes an agent throw its
    # JWT away and re-bootstrap, which would loop forever here.
    if not await is_module_enabled(db, "core.dns"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                "The DNS subsystem is disabled on this control plane, so new "
                "agents cannot register. Enable it on the Features & Integrations page."
            ),
        )
    # ``DNS_REQUIRE_AGENT_APPROVAL`` (env / settings) gates whether
    # fingerprint changes lock the agent out pending operator approval.
    # Default: false — wiping an agent's persistent volume + redeploying
    # against the same PSK should "just work" because the agent is
    # already authenticated by the bootstrap key. Operators running
    # high-trust environments flip this to true, which engages the
    # anti-hijack behaviour: any fingerprint mismatch on re-registration
    # forces a manual approval step before the agent can pull config.
    require_approval = os.environ.get("DNS_REQUIRE_AGENT_APPROVAL", "false").lower() == "true"
    client_ip = request.client.host if request.client is not None else None
    # Find by agent_id first (stable across restarts, and never moved: a row
    # the operator moved stays where they put it, whatever AGENT_GROUP says —
    # #934), then by hostname within the group resolved below.
    server: DNSServer | None = None
    if body.agent_id:
        try:
            aid = uuid.UUID(body.agent_id)
        except ValueError as e:
            raise HTTPException(status_code=422, detail=f"Invalid agent_id: {e}") from e
        res = await db.execute(select(DNSServer).where(DNSServer.agent_id == aid))
        server = res.scalar_one_or_none()
        # #2219 — the refused half of a duplicate pair (#2044) is refused here
        # too. Registering would mint it a token and overwrite the server's
        # one token hash, staling the owner's; the owner then re-registers,
        # staling this one's, and the pair trade re-registrations forever.
        # Before anything is written, so a refusal changes nothing but the
        # duplicate episode the server chip and alert read.
        if server is not None and await refuse_registration(
            db,
            server,
            _agent_instance(agent_instance),
            client_ip=client_ip,
        ):
            return _duplicate_instance_response(server)

    # #7220 — a second machine under a server's name has its own identity.
    # Refused while the row's agent is still heard from, or both would serve
    # as it. The lock makes two registrations at once take turns.
    await lock_agent_name(db, "dns", server.name if server is not None else body.hostname)
    if server is not None:
        await db.refresh(server)
        # Before the group block below, which may create a group.
        if (
            server.removing_at is None
            and not require_approval
            and await refuse_name_takeover(
                db,
                server,
                body.fingerprint,
                server.last_seen_at,
                kind="dns",
                client_ip=client_ip,
            )
        ):
            return name_in_use_response("DNS", server.name)

    # #2190 — an agent with no row yet that runs on an appliance lands in the
    # group the APPLIANCE is assigned, not the one its pod env names. The env
    # can be a chart revision behind: a roles save that switches the engine
    # and the group in one go labels the node for the new engine a few seconds
    # before helm-controller rolls the new ``AGENT_GROUP`` into its DaemonSet,
    # and a pod started in that window registered a second row in the OLD
    # group, where its cached token then kept it.
    group: DNSServerGroup | None = None
    appliance = None
    if server is None:
        appliance = await owning_appliance_for_dns_agent(db, body.hostname, body.driver)
        if appliance is not None and appliance.assigned_dns_group_id is not None:
            group = await db.get(DNSServerGroup, appliance.assigned_dns_group_id)
            if group is not None and body.group_name != group.name:
                logger.warning(
                    "dns_agent_group_follows_appliance",
                    appliance_id=str(appliance.id),
                    hostname=body.hostname,
                    driver=body.driver,
                    env_group=body.group_name,
                    assigned_group=group.name,
                    issue="#2190",
                )

    # Resolve or create group
    if group is None:
        if body.group_name:
            res = await db.execute(
                select(DNSServerGroup).where(DNSServerGroup.name == body.group_name)
            )
            group = res.scalar_one_or_none()
            if group is None:
                group = DNSServerGroup(
                    name=body.group_name, description="Auto-created by agent registration"
                )
                await add_group_with_defaults(db, group)
        else:
            res = await db.execute(
                select(DNSServerGroup).order_by(DNSServerGroup.created_at).limit(1)
            )
            group = res.scalar_one_or_none()
            if group is None:
                group = DNSServerGroup(
                    name="default", description="Auto-created by agent registration"
                )
                await add_group_with_defaults(db, group)

    if server is None:
        res = await db.execute(
            select(DNSServer).where(DNSServer.group_id == group.id, DNSServer.name == body.hostname)
        )
        server = res.scalar_one_or_none()
        # #7220 — found by name. An appliance's engine switch comes this way
        # too (#1856, a new state directory). It is let in at once (#7313) once
        # the old engine's agent has said it is stopping (#7429): the appliance
        # runs this engine now, and the row is another one's or was marked for
        # it by the Fleet save. Without that goodbye (an older agent, or the
        # call was lost) it waits like any other identity.
        engine_switch = (
            server is not None
            and appliance is not None
            and server.appliance_id in (None, appliance.id)
            and (
                server.driver != body.driver
                or (engine_switch_of(server) or ("",))[0] == body.driver
            )
            and said_goodbye(server)
            and not refused_elsewhere(server, client_ip)
        )
        if (
            server is not None
            and not engine_switch
            and server.removing_at is None
            and not require_approval
            and await refuse_name_takeover(
                db,
                server,
                body.fingerprint,
                server.last_seen_at,
                kind="dns",
                client_ip=client_ip,
            )
        ):
            return name_in_use_response("DNS", server.name)

    # #6855 — the audit row comes last, after queries that write the server's
    # row, and a record change has the audit-chain lock when it asks for that
    # row. So the lock first. Not for a row that gets another agent id: that
    # write waits for every open change that queued an op for this server, and
    # such a change may need this lock to finish.
    if server is None or (body.agent_id and server.agent_id == uuid.UUID(body.agent_id)):
        await lock_audit_chain(db)

    # Auto-generate group TSIG key on first registration if not set.
    # Used by the agent's RFC 2136 dynamic update path over loopback.
    # Shared with the #934 group-move path, which has the same need for a
    # group the operator created in the UI and no agent has registered into.
    ensure_group_tsig_key(group)

    # First server in the group is auto-elected primary so DDNS ops have
    # somewhere to land. Operator can flip later via API.
    primary_res = await db.execute(
        select(DNSServer)
        .where(DNSServer.group_id == group.id, DNSServer.is_primary.is_(True))
        .limit(1)
    )
    has_primary = primary_res.scalar_one_or_none() is not None

    pending_approval = False
    reported_host = _agent_reported_host(body)
    prev_driver = server.driver if server is not None else None
    if server is None:
        agent_id = uuid.UUID(body.agent_id) if body.agent_id else uuid.uuid4()
        server = DNSServer(
            group_id=group.id,
            name=body.hostname,
            driver=body.driver,
            host=reported_host or body.hostname,
            port=53,
            roles=body.roles,
            status="active",
            agent_id=agent_id,
            agent_fingerprint=body.fingerprint,
            pending_approval=require_approval,
            is_primary=not has_primary,
            # ``notes`` is the operator's field; the agent never writes it.
            agent_version=_reported_agent_version(body.version),
            # #7319 — the agent may hold zones from another row, one that a restore
            # of an older backup took away. Its first bundle has to differ from them.
            zone_resync_seq=resync_stamp(),
        )
        pending_approval = require_approval
        db.add(server)
        await db.flush()
        await _warn_if_second_signer(db, group, server)
    elif server.removing_at is not None:
        # #4173 — the operator is deleting this server. Re-registering would
        # revive a row a worker is about to drop; refuse until it is gone, then
        # the same call creates a fresh server.
        raise HTTPException(
            status_code=409, detail="Server is being removed; retry once the removal finishes"
        )
    else:
        # Anti-hijack: fingerprint change → force approval IFF the
        # operator has opted into the approval gate. Otherwise the
        # agent's PSK authentication is enough — a wiped agent
        # volume legitimately produces a new fingerprint and we
        # don't want to lock the operator out of their own install.
        if (
            require_approval
            and held_fingerprint(server)
            and held_fingerprint(server) != body.fingerprint
        ):
            server.pending_approval = True
            pending_approval = True
            logger.warning("dns_agent_fingerprint_mismatch", server_id=str(server.id))
        elif held_fingerprint(server) != body.fingerprint:
            end_duplicate_episode(server)  # #7313
        server.agent_fingerprint = body.fingerprint
        server.driver = body.driver
        server.roles = body.roles
        server.status = "active"
        # #3757 — heal rows an older chart registered with a bare pod name.
        # Only when the agent sent one, never while the row awaits approval
        # (a fingerprint mismatch must not redirect where its zones are read
        # from before an operator has looked), and never over an operator's
        # own edit of the host: only a value registration itself wrote moves.
        if (
            reported_host
            and not server.pending_approval
            and _host_is_registration_default(
                server.host,
                {
                    server.name.strip().rstrip(".").lower(),
                    body.hostname.strip().rstrip(".").lower(),
                },
            )
        ):
            server.host = reported_host
        # Only overwrite when the agent actually reported one: an older agent
        # sends the fixed literal (or nothing) and must not overwrite the real
        # version its own heartbeat already recorded.
        reported = _reported_agent_version(body.version)
        if reported:
            server.agent_version = reported
        if server.agent_id is None:
            server.agent_id = uuid.UUID(body.agent_id) if body.agent_id else uuid.uuid4()
            server.zone_resync_seq = resync_stamp()  # as for a new row
        elif (
            appliance is not None and body.agent_id and server.agent_id != uuid.UUID(body.agent_id)
        ):
            # #2190 — the appliance's row, found by hostname in its assigned
            # group, still carries the agent id of the engine it ran before
            # (a roles save moves the old engine's row for the new one to
            # adopt, #1856). The agent registering now is the appliance's
            # current engine, so the row takes its id: its next re-register
            # then finds the row by id rather than by name again.
            server.agent_id = uuid.UUID(body.agent_id)

    # #1782 — Technitium cannot do catalog zones (#1766). Registration must
    # not refuse (a refused agent re-bootstraps in a loop), and the group API
    # / server create / move / Fleet role assignment refuse the operator-driven
    # paths. An agent pointed straight at a catalog group lands here; say so,
    # and the group's ``catalog_unsupported_warning`` shows it in the UI.
    if group.catalog_zones_enabled and body.driver in CATALOG_UNSUPPORTED_DRIVERS:
        logger.warning(
            "dns_agent_catalog_unsupported_driver",
            server_id=str(server.id),
            group=group.name,
            driver=body.driver,
            issue="#1766",
        )

    # #4565 — and for views: only BIND9 serves them. The group's
    # ``scope_warnings`` shows it, and the agent refuses to merge the copies
    # of a zone that differs between views.
    if views_unsupported_drivers({body.driver}):
        if stranded_views := await group_view_names(db, group.id):
            logger.warning(
                "dns_agent_views_unsupported_driver",
                server_id=str(server.id),
                group=group.name,
                driver=body.driver,
                views=stranded_views[:5],
                issue="#4565",
            )

    # #5904 — and for ALIAS / LUA (#5827): the engine an agent reports can
    # differ from the one the row had (a Fleet engine switch, a re-imaged
    # node), and registration must not refuse. Warn and leave an audit row so
    # the operator sees records that are listed but never served.
    record_type_problem = await group_record_types_refusal(db, group, body.driver)
    if record_type_problem:
        logger.warning(
            "dns_agent_record_types_unsupported_driver",
            server_id=str(server.id),
            group=group.name,
            driver=body.driver,
            detail=record_type_problem,
            issue="#5904",
        )
        # The log repeats on every re-register; the audit row only when the
        # engine is new or changed, so an agent restart doesn't add one.
        if prev_driver != body.driver:
            db.add(
                AuditLog(
                    user_display_name="system:dns-agent",
                    auth_source="system",
                    action="dns.agent.register_unservable_records",
                    resource_type="dns_server",
                    resource_id=str(server.id),
                    resource_display=body.hostname,
                    new_value={
                        "driver": body.driver,
                        "group": group.name,
                        "warning": record_type_problem,
                    },
                    # Not a new result value: the audit filter, UI and
                    # forwarding severity know only the existing ones.
                    result="success",
                )
            )

    # #1858 — same posture for a key Technitium cannot use (hmac-sha224): the
    # agent skips installing it, the group's keys page shows why.
    if body.driver in UNSUPPORTED_TSIG_ALGORITHMS:
        if key_problem := await group_key_refusal(db, group.id, {body.driver}):
            logger.warning(
                "dns_agent_tsig_algorithm_unsupported",
                server_id=str(server.id),
                group=group.name,
                driver=body.driver,
                detail=key_problem,
            )

    # Mint token
    server.agent_key_id = key_id(_psk)
    token, exp = mint_agent_token(
        server_id=str(server.id),
        agent_id=str(server.agent_id),
        fingerprint=body.fingerprint,
    )
    server.agent_jwt_hash = hash_token(token)
    server.last_seen_at = datetime.now(UTC)
    server.agent_renders_soa_timers = renders_soa_timers(agent_features)
    server.agent_reports_served_serials = reports_served_serials(agent_features)
    server.agent_lacks_dnstap = lacks_dnstap(agent_features)
    await _set_packed_blocklists(db, server, agent_features)

    db.add(
        AuditLog(
            user_display_name="system:dns-agent",
            auth_source="system",
            action="dns.agent.register",
            resource_type="dns_server",
            resource_id=str(server.id),
            resource_display=body.hostname,
            new_value={
                "driver": body.driver,
                "version": body.version,
                "roles": body.roles,
            },
            result="success",
        )
    )
    await db.commit()
    await db.refresh(server)

    logger.info(
        "dns_agent_registered",
        server_id=str(server.id),
        hostname=body.hostname,
        driver=body.driver,
        pending_approval=pending_approval,
    )

    response = AgentRegisterResponseV2(
        server_id=str(server.id),
        agent_id=str(server.agent_id),
        agent_token=token,
        token_expires_at=exp,
        config_etag=server.last_config_etag,
        pending_approval=pending_approval,
        host=server.host,
    )
    # Before the agent's first poll: an agent of an older release joining a
    # group that serves the zones' own timers switches it to the literal here,
    # so its first bundle already carries a serial nobody served them under.
    await _switch_soa_timers(db, server.group_id)
    return response


_BODY_CHUNK = 64 * 1024


def _bundle_prefix(etag: str, ops: list[dict[str, Any]], remaining: int) -> bytes:
    """The per-poll head of the response: ``etag`` and the ops page, in the
    #958 wire shape. This ``json.dumps`` of at most ``dns_agent_ops_batch``
    small dicts is the only serialisation left on the request loop."""
    return (
        b'{"etag":'
        + json.dumps(etag).encode("utf-8")
        + b',"pending_record_ops":'
        + encode_body(ops)
        + b',"pending_ops_remaining":'
        + str(int(remaining)).encode("ascii")
        + b","
    )


def _iter_bundle_bytes(prefix: bytes, body_gz: bytes) -> Iterator[bytes]:
    """Stream ``prefix`` + the stored body minus its opening brace.

    The stored body is a JSON object, so dropping its first byte and
    concatenating yields one object with the per-poll keys first. A sync
    iterator: Starlette runs it in its threadpool, so gunzipping a 26 MB
    body never blocks the event loop and never exists whole in memory.
    """
    yield prefix
    inflater = zlib.decompressobj(16 + zlib.MAX_WBITS)
    opened = False
    for offset in range(0, len(body_gz), _BODY_CHUNK):
        out = inflater.decompress(body_gz[offset : offset + _BODY_CHUNK])
        if not opened and out:
            out = out[1:]
            opened = True
        if out:
            yield out
    tail = inflater.flush()
    if not opened and tail:
        tail = tail[1:]
    if tail:
        yield tail


def _bundle_response(
    bundle: DNSAgentBundle, body_gz: bytes, ops: list[dict[str, Any]], remaining: int
) -> StreamingResponse:
    return StreamingResponse(
        _iter_bundle_bytes(_bundle_prefix(bundle.etag, ops, remaining), body_gz),
        media_type="application/json",
        headers={"ETag": format_etag(bundle.etag)},
    )


# #5025 — a poll header an agent sends only when it holds the body for the
# ``If-None-Match`` it presents and can apply an ops page without a fresh copy
# of it. Per request, not a feature flag: the agent withholds it whenever the
# bundle it holds is not the live, cleanly applied one. An agent that never
# sends it (every release before this one) is served exactly as before.
OPS_ONLY_HEADER = "X-Spatium-Ops-Only"


def _ops_only_response(
    bundle: DNSAgentBundle, ops: list[dict[str, Any]], remaining: int
) -> Response:
    """The ops page alone (#5025): the head ``_bundle_prefix`` puts in front
    of the stored body, closed, with no body behind it. Same keys and order,
    so an agent that reads only the head of a reply treats it like a full one."""
    head = _bundle_prefix(bundle.etag, ops, remaining)
    return Response(
        content=head + b'"ops_only":true}',
        media_type="application/json",
        headers={"ETag": format_etag(bundle.etag)},
    )


class _InlineRenderFailed(Exception):
    """The api's inline attempt raised; the poll falls back to the worker."""


async def _render_inline(db: AsyncSession, server: DNSServer) -> DNSAgentBundle | None:
    """Migration-release fallback: build in the request as before, store it.

    Once per (server, version) — the store is idempotent on the watermark
    and a concurrent render (another replica, or the worker) simply wins;
    then this poll serves the row that won.

    A render that raises here is the api's opportunistic attempt, not the
    control plane's verdict on the server's bundle, and is NOT recorded on
    the server row. At a million records the records query outlives the
    api's 30 s ``command_timeout`` on every attempt: recorded, each one
    stamped ``bundle_render_status = failed`` (firing
    ``agent_bundle_render_failed`` while the worker was rendering fine) and
    kept the render-missing sweep backing off the server for its 5-minute
    failed window, re-stamped by every poll — so a lost or crashed worker
    render of that server was never retried. The failure is logged and
    counted instead, and the caller holds the poll on the worker's render.
    """
    server_id = server.id  # a rollback expires the instance
    try:
        outcome = await render_and_store(db, server, rendered_by=RENDERED_BY_API)
    except Exception as exc:
        await db.rollback()
        AGENT_BUNDLE_INLINE_FAILURES.labels(family="dns").inc()
        logger.warning(
            "dns_agent_bundle_inline_render_failed",
            server_id=str(server_id),
            error=f"{type(exc).__name__}: {exc}",
        )
        raise _InlineRenderFailed from exc
    # Commit now: the stored row serves every other poller of this server.
    await db.commit()
    if outcome.bundle is not None:
        AGENT_BUNDLE_INLINE_RENDERS.labels(family="dns").inc()
        return outcome.bundle
    await refresh_agent_server(db, server)
    return await bundle_store.newest(db, server)


# A bundle read by a poll can be pruned before its body is loaded when two
# newer renders store in between (``bundle_store.load_body``). The poll then
# serves the newest; this bounds how often one poll re-reads before it falls
# back to waiting for the next wake.
_PRUNED_RETRIES = 3

_INLINE_LOCK_PREFIX = "spatium:bundle:inline:"
_INLINE_BACKOFF_PREFIX = "spatium:bundle:inline-backoff:"
# Longer than any inline attempt: the records query alone is capped by the
# api's 30 s command_timeout, the serialisation and store follow it.
_INLINE_LOCK_SECONDS = 180
_RELEASE_IF_OWNER = """
if redis.call('get', KEYS[1]) == ARGV[1] then
    return redis.call('del', KEYS[1])
end
return 0
"""


def _inline_eligible(server: DNSServer) -> bool:
    """Whether the api may build this server's bundle itself, now.

    A server that has never had a bundle: yes. Nothing is being raced, and
    it is the case the fallback exists for (the upgrade from a release
    before stored bundles brings every server in with none, and its worker
    may still be that release). A server whose bundle is stale: only once
    it has waited longer than the bound for the worker. The worker renders
    every marked bundle within seconds and every render that lands restarts
    ``bundle_dirty_at``, so while it keeps up no bundle waits past the bound
    and the api builds nothing, however many changes a storm commits
    (without the bound a 250k-record seed had the api build the growing
    bundle 48 times, up to 480k records and 16 s each, beside the worker).
    A bundle that is stale only because an older renderer revision
    rendered it waits for the sweep.
    """
    if server.bundle_watermark is None:
        return True
    if server.bundle_dirty_at is None:
        return False
    waited = (datetime.now(UTC) - server.bundle_dirty_at).total_seconds()
    return waited >= settings.dns_agent_bundle_inline_fallback_after_seconds


async def _bounded_inline(db: AsyncSession, server: DNSServer) -> DNSAgentBundle | None:
    """The inline fallback, bounded: eligible servers only, one attempt per
    server at a time across replicas, none during a failed attempt's backoff.

    Returns the bundle it rendered (or the row a concurrent render won with),
    or ``None`` when it did not try. Raises ``_InlineRenderFailed`` when the
    attempt failed, after starting the backoff. Redis is advisory: without it
    the attempt is made unbounded, as the fallback always did.
    """
    if not _inline_eligible(server):
        return None
    sid = str(server.id)
    lock_key = _INLINE_LOCK_PREFIX + sid
    backoff_key = _INLINE_BACKOFF_PREFIX + sid
    token = uuid.uuid4().hex
    # Any: the redis stubs type eval() as ``Awaitable[str] | str``.
    client: Any = None
    try:
        client = make_async_redis(
            settings.redis_url, socket_connect_timeout=2.0, socket_timeout=ANSWER_TIMEOUT_SECONDS
        )
        if await client.exists(backoff_key) or not await client.set(
            lock_key, token, nx=True, ex=_INLINE_LOCK_SECONDS
        ):
            await client.aclose()
            return None
    except Exception as exc:  # noqa: BLE001 — advisory: render unbounded
        logger.warning("dns_agent_bundle_inline_lock_unavailable", error=str(exc))
        client = None
    try:
        return await _render_inline(db, server)
    except _InlineRenderFailed:
        if client is not None:
            try:
                await client.set(
                    backoff_key,
                    "1",
                    ex=max(1, int(settings.dns_agent_bundle_inline_fallback_backoff_seconds)),
                )
            except Exception:  # noqa: BLE001
                pass
        raise
    finally:
        if client is not None:
            try:
                await client.eval(_RELEASE_IF_OWNER, 1, lock_key, token)
                await client.aclose()
            except Exception:  # noqa: BLE001
                pass


_AGENT_INSTANCE_MAX = 64  # dns_record_op.dispatched_to


def _agent_instance(raw: str | None) -> str | None:
    """The agent's instance id, or None when it sent none or an unusable one
    (an older agent; its ops are left to the 5-minute reset)."""
    value = (raw or "").strip()
    if not value or len(value) > _AGENT_INSTANCE_MAX or not value.isprintable():
        return None
    return value


#: #2044 — set on the 409 a refused duplicate agent receives, so it can tell
#: this refusal from any other 409 without parsing the body.
DUPLICATE_INSTANCE_HEADER = "X-Spatium-Duplicate-Agent-Instance"


def _duplicate_instance_response(server: DNSServer) -> JSONResponse:
    """409 for a poll (#2044) or a registration (#2219) from an agent process
    that does not own ``server``.

    Not 401 / 404: those make the agent drop its token and re-register
    (#2052), which would not change which process owns the row. The agent logs
    the refusal and keeps serving its cached config, polling again on a slow
    backoff; it takes the server back by itself if the owner stops polling."""
    return JSONResponse(
        status_code=409,
        headers={DUPLICATE_INSTANCE_HEADER: "1"},
        content={
            "detail": (
                f"Another agent process is polling as DNS server '{server.name}'. "
                "Two live agents share one server identity (a cloned VM or a "
                "copied agent state directory keeps the same agent_id); only the "
                "most recent one is served. Stop the other agent, or give it its "
                "own identity by clearing its state directory."
            )
        },
    )


@router.get("/config")
async def agent_config_longpoll(
    request: Request,
    db: DB,
    response: Response,
    if_none_match: str | None = Header(default=None, alias="If-None-Match"),
    agent_instance: str | None = Header(default=None, alias=AGENT_INSTANCE_HEADER),
    ops_only: str | None = Header(default=None, alias=OPS_ONLY_HEADER),
    auth: tuple[DNSServer, dict[str, Any]] = Depends(_auth_any_agent),
) -> Any:
    """Long-poll for config changes.

    Returns 304 if the server's current bundle matches If-None-Match.
    Otherwise holds the connection up to LONGPOLL_TIMEOUT_SECONDS waiting for
    any change, then returns the current bundle with a new ETag.

    #1111 — the bundle is no longer assembled here. It is rendered once per
    (server, watermark) by the worker (``app.tasks.agent_bundles``) and
    stored in ``dns_agent_bundle``; this handler reads one small row per
    wake, compares ``If-None-Match`` with the stored ETag, splices the
    per-server ops page in front of the stored bytes and streams them. No
    assembly and no 26 MB string on the request loop whatever the group's
    record count, and one build per change instead of one per agent per
    change (it used to be one per agent per wake, and one per PAGE while
    ops were pending).

    The agents' contract is unchanged: weak ETag / 304 / the body shape /
    the "200 while ops are pending" fast path / ``structural_etag`` / the
    #882 quarantine. One deliberate difference: the ETag is the stored
    body's and no longer folds the ops page in, so a page does not rotate
    it — the fast path answers 200 with the same ETag and the next page,
    and the poll after the last ack answers 304 instead of re-sending the
    whole body. The agent never short-circuits on an unchanged ETag (it
    saves, compares ``structural_etag``, drains the ops), so nothing on its
    side changes.

    #5025 — except for an agent that sends ``X-Spatium-Ops-Only: 1``: it says
    it holds the body for the ``If-None-Match`` it presents. When that ETag is
    the stored bundle's and ops are pending, the answer is the ops page alone
    (``_ops_only_response``) and the body is neither loaded nor streamed: a
    250 MB body re-sent, re-parsed and re-saved for every 5,000-op page was
    most of the time a bulk load took to drain. A mismatched ETag, or no
    pending ops, answers as before, and so does any agent without the header.

    The ops page is gated to what the stored bundle's snapshot covers: an
    op whose transaction had not committed when its render read rides with
    the next render, whose dirty mark its own commit made. Every body an
    agent holds is therefore a superset of every op it has applied — the
    invariant the inline build had by construction, and what keeps a later
    structural re-render (or a restart replaying the cached bundle) from
    dropping a record the agent already applied incrementally.

    The newest bundle this release stored is served even when changes have
    been committed since it was rendered (``bundle_store.newest``). Under a
    write storm marks arrive faster than renders finish, so no render is
    current until the writes stop; serving only a current one held every
    agent on its last config for the whole storm. Now each render the
    worker lands reaches the agents, at most one render behind; that is
    safe because of the gate above. A bundle that is not current also has
    its render enqueued (the worker coalesces duplicates), and the poll
    holds on the wake the worker publishes when one lands. With nothing
    stored for this release the poll holds, 304 at the deadline.

    While ``settings.dns_agent_bundle_inline_fallback`` is on (the
    migration release, whose worker may still be one release behind), the
    api renders inline, exactly the old build, but only where the worker
    has not (``_inline_eligible``): a bundle stale for longer than
    ``dns_agent_bundle_inline_fallback_after_seconds``, or a server that
    has never had one. One attempt per server at a time, none during a
    failed attempt's backoff, and a failed attempt leaves the poll on the
    worker's renders like the fallback being off.

    #2042 — an agent that is replaced leaves this handler running: nothing
    cancels a long-poll when its client goes, so a record change committed
    in the next seconds was paged into a response nobody read and sat
    ``in_flight`` until the 5-minute unacknowledged reset. Two guards. The
    agent names its process on every poll (``X-Spatium-Agent-Instance``),
    each shipped op records it and when its poll started, and every pass
    first returns the ops ``in_flight`` to a different instance, shipped by a
    poll that started before this one, to ``pending`` so this poll ships
    them. And a handler whose client has disconnected rolls its page back
    instead of committing it; that check is advisory (TCP may not have
    noticed yet), the instance id is what makes the recovery certain.

    #2044 — that recovery assumes the other instance is GONE. Two processes
    live on one server identity took each op back from each other on every
    poll until its retries ran out. So one instance owns the server
    (``agent_instance.claim_poll``): a new one takes over at once, the one it
    displaced is refused with 409 if it polls again while the owner is live,
    and a poll whose instance lost ownership while it waited stops before it
    pages anything.
    """
    server, _payload = auth
    instance = _agent_instance(agent_instance)
    # #2042 — ranks this poll against any other the API holds for the server;
    # see ``return_ops_dispatched_elsewhere``.
    poll_started_at = datetime.now(UTC)
    if server.pending_approval:
        response.headers["X-Spatium-Pending-Approval"] = "1"
        return {"pending_approval": True, "etag": None}
    # #2044 — one agent process owns the server at a time. A second live one
    # on the same identity is refused here rather than served ops, or the two
    # take each op back from each other until its retries are spent.
    if instance is not None and not await claim_poll(
        db,
        server,
        instance,
        now=poll_started_at,
        client_ip=request.client.host if request.client is not None else None,
    ):
        return _duplicate_instance_response(server)

    # #4040 — the shape this agent can read is the one its request header
    # says, not the stored flag, which is only as fresh as its last register
    # or heartbeat: an agent rolled back to an older image polls before it
    # heartbeats. A change is recorded (and the bundle re-rendered) here, and
    # a stored bundle of the other shape is never served meanwhile.
    req_packed = renders_packed_blocklists(request.headers.get(AGENT_FEATURES_HEADER))
    if req_packed != bool(server.agent_renders_packed_blocklists):
        await _set_packed_blocklists(db, server, request.headers.get(AGENT_FEATURES_HEADER))
        await db.commit()

    deadline = asyncio.get_running_loop().time() + LONGPOLL_TIMEOUT_SECONDS
    # #5351 — when this request started; see ``dispatch_budget`` below.
    request_started = time.monotonic()
    dispatch_budget = settings.dns_agent_dispatch_deadline_seconds
    enqueued = False
    inline_tried = False
    pruned_retries = 0
    # #358 — subscribe to this agent's wake channels BEFORE the first read so
    # a change (or a render) that commits + publishes during this request
    # can't land in the gap. A wake collapses the re-poll latency; with
    # Redis down the subscription degrades to the old poll interval.
    async with wake_subscription(dns_wake_channels(server)) as wake:
        while True:
            # The server row carries the dirty sequence and the watermark of
            # the newest stored bundle; refresh it so a change committed on
            # any replica, or the worker's store, is seen here
            # (expire_on_commit=False: no commit in the loop expires it).
            await refresh_agent_server(db, server)
            if instance is not None and server.agent_instance not in (None, instance):
                # #2044 — another agent process took the server over while this
                # poll waited: a replacement (this poll is the departed agent's
                # leftover, read by nobody) or a second live agent. Either way
                # it must not page ops; the new owner's polls ship them.
                return _duplicate_instance_response(server)
            # The newest bundle this release stored, current or not: under a
            # write storm no render is current until the writes stop, and
            # each one that lands is served as it lands (docstring).
            bundle = await bundle_store.newest(db, server)
            wrong_shape = bundle is not None and bundle.packed_blocklists != req_packed
            if wrong_shape:
                # Rendered for an agent that read packed entries (or the
                # reverse): this one cannot read it. Wait for the re-render.
                bundle = None
            if wrong_shape or not bundle_store.is_current(server):
                if settings.dns_agent_bundle_inline_fallback and not inline_tried:
                    try:
                        rendered = await _bounded_inline(db, server)
                        inline_tried = rendered is not None
                        if rendered is not None:
                            bundle = rendered
                    except _InlineRenderFailed:
                        # Once per poll: the worker's renders serve it instead.
                        inline_tried = True
                        await refresh_agent_server(db, server)
                        bundle = await bundle_store.newest(db, server)
                        if bundle is not None and bundle.packed_blocklists != req_packed:
                            bundle = None
                if not enqueued and (wrong_shape or not bundle_store.is_current(server)):
                    await enqueue_renders([server.id])
                    enqueued = True
            if bundle is not None:
                if instance is not None and await return_ops_dispatched_elsewhere(
                    db, server.id, instance, poll_started_at=poll_started_at
                ):
                    # Committed on its own: this pass may ship nothing (a
                    # paused server) and then waits, and a wait must not hold
                    # op row locks the heartbeat needs.
                    await db.commit()
                ops: list[dict[str, Any]] = []
                remaining_ops = 0
                if dispatch_budget > 0 and time.monotonic() - request_started > dispatch_budget:
                    # #5351 — the inline render (or a slow wait) outlived the
                    # agent's request timeout: it has given up and a page
                    # marked in_flight now would be dispatched to nobody and
                    # wait out the unacknowledged-op reset. Ship the bundle
                    # alone; the agent's next poll pages the ops.
                    if etag_matches(if_none_match, bundle.etag):
                        AGENT_BUNDLE_SERVED.labels(family="dns", outcome="not_modified").inc()
                        return Response(status_code=304, headers={"ETag": format_etag(bundle.etag)})
                    body_gz = await bundle_store.load_body(db, bundle)
                    if body_gz is not None:
                        server.last_config_etag = bundle.etag
                        await db.commit()
                        AGENT_BUNDLE_SERVED.labels(family="dns", outcome="full").inc()
                        return _bundle_response(bundle, body_gz, [], 0)
                    return Response(status_code=304)
                # Under views the body carries record changes (their ops were
                # retired by the render) but never a DNSSEC op: page those
                # regardless (#1946).
                ops, remaining_ops = await page_pending_ops(
                    db,
                    server,
                    up_to=bundle.snapshot_at,
                    visible_xacts=bundle.visible_xacts,
                    non_record_only=not bundle.ships_ops,
                    dispatched_to=instance,
                    poll_started_at=poll_started_at,
                )
                if ops and await request.is_disconnected():
                    # #2042 — the agent this poll was for is gone; marking
                    # the page in_flight would ship it to nobody.
                    await db.rollback()
                    AGENT_BUNDLE_SERVED.labels(family="dns", outcome="client_gone").inc()
                    return Response(status_code=304)
                # Early return if there are pending ops (fast-path per §3)
                if ops and ops_only == "1" and etag_matches(if_none_match, bundle.etag):
                    server.last_config_etag = bundle.etag
                    await db.commit()
                    AGENT_BUNDLE_SERVED.labels(family="dns", outcome="ops_only").inc()
                    return _ops_only_response(bundle, ops, remaining_ops)
                if not etag_matches(if_none_match, bundle.etag) or ops:
                    # The body before the commit, and never assumed: the
                    # worker keeps dns_agent_bundle_keep_versions rows per
                    # server, and under a write storm (the api's loop
                    # saturated, this request waiting between statements)
                    # two newer renders can store and prune this bundle
                    # after it was read. The row being gone means a newer
                    # render exists: undo this page's in_flight marks (it
                    # was never shipped) and serve the newest instead of
                    # answering 500.
                    body_gz = await bundle_store.load_body(db, bundle)
                    if body_gz is not None:
                        server.last_config_etag = bundle.etag
                        await db.commit()
                        AGENT_BUNDLE_SERVED.labels(family="dns", outcome="full").inc()
                        return _bundle_response(bundle, body_gz, ops, remaining_ops)
                    await db.rollback()
                    bundle = None  # expired by the rollback; never read again
                    # Re-read and re-page from scratch: the page is gated to
                    # the bundle it ships with, never reused. Bounded; past
                    # the bound the poll waits for the next wake as usual.
                    pruned_retries += 1
                    if (
                        pruned_retries <= _PRUNED_RETRIES
                        and deadline - asyncio.get_running_loop().time() > 0
                    ):
                        continue
            remaining = deadline - asyncio.get_running_loop().time()
            if remaining <= 0:
                headers = {"ETag": format_etag(bundle.etag)} if bundle is not None else {}
                AGENT_BUNDLE_SERVED.labels(family="dns", outcome="not_modified").inc()
                return Response(status_code=304, headers=headers)
            # #3479: end this pass's read transaction before the wait. Held
            # through it, the reads' locks (the op queue's among them) made any
            # ACCESS EXCLUSIVE lock wait out the whole hold: a factory reset's
            # TRUNCATE queued behind them, every reader after it queued behind
            # the TRUNCATE, and the minute's alert evaluation closed a deadlock
            # in that queue. Nothing is pending here (a page with ops was
            # answered above; return_ops_dispatched_elsewhere commits its own),
            # and expire_on_commit=False keeps ``server`` and ``bundle`` loaded
            # for the next pass and the 304.
            await db.commit()
            if await wake.wait(min(WAKE_TICK_SECONDS, remaining)) == WakeResult.SHUTDOWN:
                # #3015 — this api process is stopping: end the hold now so the
                # next pass makes one last ETag check and answers 304, and the
                # agent re-polls another pod instead of being cancelled.
                deadline = asyncio.get_running_loop().time()


@router.post("/heartbeat", response_model=AgentHeartbeatResponseV2)
async def agent_heartbeat(
    request: Request,
    body: AgentHeartbeatRequest,
    db: DB,
    agent_instance: str | None = Header(default=None, alias=AGENT_INSTANCE_HEADER),
    auth: tuple[DNSServer, dict[str, Any]] = Depends(_auth_any_agent),
    agent_key_header: str | None = Header(default=None, alias=AGENT_KEY_ID_HEADER),
) -> AgentHeartbeatResponseV2:
    """Heartbeat: updates last_seen_at, processes op ACKs, rotates token if near expiry.

    Accepted from a server waiting for approval, whose op ACKs are ignored.
    """
    server, payload = auth
    now = datetime.now(UTC)
    ops_ack = [] if server.pending_approval else body.ops_ack
    # #2044 — a process the owner displaced (the refused half of two live
    # agents on one identity) still heartbeats. Its liveness and acks count;
    # what it reports about its daemon, config and spool describes a process
    # that is not being served, so it stays off the row.
    instance = _agent_instance(agent_instance)
    displaced = is_displaced(server, instance)
    # #4139 — a new process announces itself with a heartbeat BEFORE its boot
    # apply (1.4 s to a minute: a zone that will not load is waited on). The
    # takeover that retires its predecessor's stale ``ok`` happens here, not on
    # the first config poll, which comes only after the boot apply. A heartbeat
    # that names no process (an older agent) is served exactly as before.
    if (
        instance is not None
        and not displaced
        and server.agent_instance not in (None, instance)
        and not await claim_poll(
            db,
            server,
            instance,
            now=now,
            client_ip=request.client.host if request.client is not None else None,
        )
    ):
        displaced = True
    # An agent that names no process (an older image, after a rollback) is
    # alive again; the others withdraw a goodbye by taking over (#7429).
    if instance is None:
        forget_goodbye(server)
    # #1929 — the ops this heartbeat writes are locked before the server row
    # (``row_locks``): its first write to the server row is flushed by the
    # next statement, so the lock has to come before any of them.
    # #5367 — the stale set is bounded, so a backlog cannot stretch this one
    # transaction past the agent's HTTP timeout.
    stale_ids = await stale_in_flight_ids(db, server.id, now=now)
    await lock_heartbeat_ops(db, server.id, ops_ack, now, stale_ids)
    server.last_seen_at = now
    server.last_health_check_at = now
    # #2853 — a disabled server stays ``disabled`` (the health task's verdict):
    # its agent is still checking in, which is liveness, not re-enablement.
    server.status = "active" if server.is_enabled else "disabled"
    if not displaced:
        # Capture the source IP so the operator can identify which host
        # this agent is running on — the operator-set ``host`` column is
        # just a label that may not match the real machine in NAT /
        # distributed deployments.
        if request.client is not None:
            server.last_seen_ip = request.client.host
        # #4738 — which pre-shared key this agent has. An older agent sends
        # none, and what its registration recorded stays.
        if key_fp := reported_key_id(agent_key_header):
            server.agent_key_id = key_fp

        # #638 — only overwrite when the agent actually reported a version. A probe
        # that failed answers None, and clobbering a known-good value with NULL
        # would make the PowerDNS LMDB preflight fall back to "unknown" for no
        # reason.
        if body.daemon_version:
            server.daemon_version = body.daemon_version
        # #2078 — likewise only when reported (an older agent omits it).
        if body.agent_version:
            server.agent_version = body.agent_version
        # #1171 — on every heartbeat, from the header: the same server row is run
        # by an older agent until the upgrade replaces its pod, and by an older one
        # again if a node is rolled back.
        server.agent_renders_soa_timers = renders_soa_timers(
            request.headers.get(AGENT_FEATURES_HEADER)
        )
        server.agent_reports_served_serials = reports_served_serials(
            request.headers.get(AGENT_FEATURES_HEADER)
        )
        server.agent_lacks_dnstap = lacks_dnstap(request.headers.get(AGENT_FEATURES_HEADER))
        await _set_packed_blocklists(db, server, request.headers.get(AGENT_FEATURES_HEADER))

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

        # Phase 8f-7 — auto-clear the operator-intent stamp once the agent
        # confirms it landed. The Fleet view's "pending" indicator drops
        # to None as soon as installed_appliance_version matches the
        # desired one + the slot upgrade reported done. Cancellation flow
        # (operator cleared desired_ manually before the agent picked it
        # up) is handled by the Fleet endpoint's clear handler — that
        # already nulls both fields directly.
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
        # after the reboot landed. We don't have a discrete "I rebooted"
        # signal from the agent, but: agents heartbeat every ~30 s, the
        # host reboot takes ~30-60 s, so any heartbeat that arrives more
        # than 15 s after the request was stamped AND finds the request
        # still set is post-reboot by construction (a pre-reboot agent
        # wouldn't be heartbeating — the container's down). 15 s is a
        # safety margin to avoid races where the heartbeat arrives mid-
        # ConfigBundle-pickup but the box hasn't actually rebooted yet.
        if server.reboot_requested and server.reboot_requested_at is not None:
            elapsed = (datetime.now(UTC) - server.reboot_requested_at).total_seconds()
            if elapsed > 15:
                server.reboot_requested = False
                server.reboot_requested_at = None

        # #882 — the config-apply verdict. ``body.config`` has been declared on
        # this model since it was written and read by nothing; a server could be
        # reachable, healthy and serving a config the operator never approved.
        # #2018 — on the appliance the kubelet kills the whole container when
        # named hits its memory limit, the agent with it, so the agent never
        # records the kill and its restarted self reports ``ok``. The supervisor
        # carries the kubelet's ``OOMKilled`` on its heartbeat; while that kill
        # is current it is the daemon state, whatever the agent says. #3552 —
        # and it names a death-during-apply verdict out of memory.
        appliance = await owning_appliance_for_dns_server(db, server)
        role_health = fresh_role_health(appliance, now)
        apply_reported_status(
            server,
            body.config,
            agent_kind="dns",
            server_id=str(server.id),
            container_oom=container_oom_kill(role_health, server.driver, now),
        )
        # #1077 — spool state. Only written when the heartbeat carries it.
        apply_reported_spool(server, body.spool, agent_kind="dns", server_id=str(server.id))
        # #3551 — the container's memory limit, for the group memory estimate.
        if "memory_limit_bytes" in body.model_fields_set:
            server.memory_limit_bytes = body.memory_limit_bytes or None
        # #4193 — actual memory use, plus a sample for the history.
        await apply_reported_memory(
            db,
            server,
            body.memory,
            sample_model=DNSMetricSample,
            agent_kind="dns",
        )
        # #1067 — the daemon state. ``body.daemon`` has been declared on this model
        # since it was written and read by nothing: an agent whose ``named`` never
        # started (no bundle yet — #1061 says ``degraded`` on every heartbeat) was
        # indistinguishable from a healthy one.
        daemon_report, daemon_stamp = effective_daemon_report(
            body.daemon,
            role_health,
            server.driver,
            now,
        )
        apply_reported_daemon_state(
            server,
            daemon_report,
            agent_kind="dns",
            server_id=str(server.id),
            now=min(daemon_stamp, now),
        )

    # Process op ACKs — batched, and scoped to this agent's own ops (#1232).
    retried_deletes = await apply_acks(db, server.id, ops_ack)
    # #1232 — then return any op this agent was sent and never acknowledged
    # (it restarted, or the long-poll response was lost) to the retry path.
    # After the acks, so an ack arriving now is not reset under it; here and
    # not in the long-poll, because this transaction always commits.
    await reset_unacknowledged_ops(db, server.id, now=now, only_ids=stale_ids)

    rotated_token = None
    rotated_exp = None
    # #2219 — not for the refused half of a duplicate pair: its new token's
    # hash would replace the owner's and stale it. Its token runs out instead,
    # and the re-registration that follows is refused until the owner stops.
    if needs_rotation(payload) and not is_refused(server, _agent_instance(agent_instance), now):
        rotated_token, rotated_exp = mint_agent_token(
            server_id=str(server.id),
            agent_id=str(server.agent_id),
            fingerprint=held_fingerprint(server) or "",
        )
        server.agent_jwt_hash = hash_token(rotated_token)

    await db.commit()
    response = AgentHeartbeatResponseV2(
        server_id=str(server.id),
        status=server.status,
        acknowledged_at=now,
        rotated_token=rotated_token,
        rotated_expires_at=rotated_exp,
    )
    group_id = server.group_id
    if ops_ack:
        # #5366 — acks free room under the in-flight cap; wake this server's
        # long-poll so it ships the next page now, not at the next tick.
        await publish_wake(dns_server_channel(server.id))
    await _reassert_after_commit(db, server.id, retried_deletes)
    # #1171 — the heartbeat that finishes a roll (the group's last BIND9 agent
    # now renders the zones' own SOA timers), or brings an older agent back,
    # switches the group and moves the serials.
    await _switch_soa_timers(db, group_id)
    return response


@router.post("/goodbye", status_code=status.HTTP_204_NO_CONTENT)
async def agent_goodbye(
    db: DB,
    authorization: str | None = Header(default=None),
    agent_instance: str | None = Header(default=None, alias=AGENT_INSTANCE_HEADER),
    auth: tuple[DNSServer, dict[str, Any]] = Depends(_auth_agent),
) -> None:
    """The agent was told to stop (#7429). Noted on the server's row, where it
    lets the new engine of an open Fleet engine switch register at once; with
    no switch open it changes nothing."""
    server, _payload = auth
    token = (authorization or "").split(None, 1)[-1].strip()
    if await note_goodbye(db, server, _agent_instance(agent_instance), hash_token(token)):
        logger.info("dns_agent_goodbye", server_id=str(server.id), server=server.name)


@router.get("/record-ops")
async def agent_record_ops(
    db: DB,
    auth: tuple[DNSServer, dict[str, Any]] = Depends(_auth_agent),
) -> dict[str, Any]:
    """One page of this server's queued record ops, out of band.

    Agents pick ops up from the long-poll bundle; this is the same page — the
    same backoff, the same ``in_flight`` marking and ``dispatch`` stamp
    (#1232) — for a caller that wants the ops without the bundle. It used to
    return every ``pending`` op unmarked, which bypassed the backoff, and an
    error ack for an op fetched that way was not counted.
    """
    server, _ = auth
    ops, remaining = await page_pending_ops(db, server)
    await db.commit()
    return {"server_id": str(server.id), "ops": ops, "remaining": remaining}


@router.post("/ops/{op_id}/ack")
async def agent_ops_ack(
    op_id: uuid.UUID,
    body: dict[str, Any],
    db: DB,
    auth: tuple[DNSServer, dict[str, Any]] = Depends(_auth_agent),
) -> dict[str, str]:
    """Out-of-band op acknowledgment (also piggybacked on heartbeat)."""
    server, _ = auth
    # #1929 — locked first (``row_locks``): an op a group move deleted is a
    # 404, not a StaleDataError when the ack's flush finds it gone.
    if not await lock_op_ids(db, DNSRecordOp.id == op_id, DNSRecordOp.server_id == server.id):
        raise HTTPException(status_code=404, detail="Op not found")
    retried_deletes = await ack_op(
        db, str(op_id), body.get("result", "error"), body.get("message"), server_id=server.id
    )
    server_id = server.id
    await db.commit()
    await _reassert_after_commit(db, server_id, retried_deletes)
    return {"status": "ok"}


async def _reassert_after_commit(
    db: AsyncSession, server_id: uuid.UUID, retried: list[tuple[str, dict[str, Any]]]
) -> None:
    """#3688: the #1800 PTR re-assert, in a transaction of its own after the
    ack has committed, holding no op row (see ``apply_acks``).

    A failure here (a deadlock, a lost connection) is logged and rolled back,
    never raised: the acks, the reset and any rotated token are already
    committed, and a 500 would keep the rotated token from the agent (whose
    old one no longer matches) and have it resend acks that already landed.
    The PTR is left for the next structural pass, as before #1800."""
    if not retried:
        return
    try:
        await reassert_after_retried_deletes(db, server_id, retried)
        await db.commit()
    except Exception:
        await db.rollback()
        logger.warning("dns_ptr_reassert_after_ack_failed", server_id=str(server_id), exc_info=True)


def _serial_ahead(serial: int, ours: int) -> bool:
    """Whether ``serial`` is later than ``ours`` in RFC 1982 serial arithmetic."""
    return 0 < (serial - ours) % 2**32 < 2**31


async def _bind9_group_floor(
    db: AsyncSession,
    server_id: uuid.UUID,
    group_id: uuid.UUID,
    zones: dict[uuid.UUID, DNSZone],
    reported: dict[uuid.UUID, int],
) -> dict[uuid.UUID, int]:
    """The serial a BIND9 group's zones may take from what its servers serve
    (#5297): per zone, the LOWEST serial among this report and every other
    server the zone's ops go to, and only when all of them serve one ahead of
    ours. ``reported`` is this server's report for zones already ahead of ours;
    ``zones`` holds the rows, locked and read again by the caller.

    A zone is left out (not adopted) when any other server:

    * runs an agent that does not report the serial named serves
      (``served-serials``, #2835), or is not BIND9: its number cannot be read
      as named's, so the floor is unknown;
    * has not reported the zone since the zone last changed
      (``reported_at`` after ``modified_at``, both database time): it has not
      been seen with that change, so it may be about to serve a lower serial
      than another server, or be down;
    * serves the zone at or below ours: it is behind, legitimately (the
      change has not reached it yet) or not, and the zone does not move past
      it.

    The other servers are those the record ops go to: enabled, not being
    removed, with an agent. A paused server (maintenance) still gets them, so
    it counts, and a group with one paused holds its serial until it reports.
    """
    peers = (
        await db.execute(
            select(DNSServer.id, DNSServer.driver, DNSServer.agent_reports_served_serials).where(
                DNSServer.group_id == group_id,
                DNSServer.id != server_id,
                DNSServer.is_enabled.is_(True),
                DNSServer.removing_at.is_(None),
            )
        )
    ).all()
    peers = [p for p in peers if not is_agentless(p.driver)]
    if not peers:
        return reported
    if any(p.driver != "bind9" or not p.agent_reports_served_serials for p in peers):
        return {}
    states = {
        (st.server_id, st.zone_id): st
        for st in (
            await db.execute(
                select(DNSServerZoneState).where(
                    DNSServerZoneState.server_id.in_([p.id for p in peers]),
                    DNSServerZoneState.zone_id.in_(list(reported)),
                )
            )
        )
        .scalars()
        .all()
    }
    out: dict[uuid.UUID, int] = {}
    for zone_id, serial in reported.items():
        zone = zones[zone_id]
        ours = int(zone.last_serial or 0)
        served = [serial]
        for p in peers:
            st = states.get((p.id, zone_id))
            theirs = st.reported_serial if st is not None else None
            if (
                st is None
                or theirs is None
                or zone.modified_at is None
                or st.reported_at <= zone.modified_at
            ):
                break
            served.append(theirs)
        else:
            if all(_serial_ahead(s, ours) for s in served):
                out[zone_id] = (ours + min((s - ours) % 2**32 for s in served)) % 2**32
    return out


class ZoneStateEntry(BaseModel):
    zone_name: str
    # SOA serial: unsigned 32-bit (RFC 1035 §3.3.13), so 0..2^32-1, not int32.
    serial: int = Field(ge=0, le=4294967295)


class ZoneStateReport(BaseModel):
    zones: list[ZoneStateEntry]


@router.post("/zone-state")
async def agent_zone_state(
    body: ZoneStateReport,
    db: DB,
    auth: tuple[DNSServer, dict[str, Any]] = Depends(_auth_agent),
) -> dict[str, int]:
    """Agents POST the serial they just rendered, per zone.

    Called after a successful ``apply_config`` pass — the serial
    reported here is the "ground truth" of what this particular
    server is serving, as distinct from ``DNSZone.last_serial`` which is
    the latest value the control plane *pushed*. Used for per-server
    drift detection on the zone detail page + (future) a
    ``zone_serial_drift`` alert-rule type.

    Upsert by ``(server_id, zone_id)`` — no history, one row per
    pair. The names are the bundle's own, and each is looked up among the
    live zones of the reporting server's group (#1408). A name the group
    does not hold (the zone was deleted from the control plane but the agent
    still serves it; the next config bundle drops it) or holds more than once
    (one zone per view, and the report names no view) is skipped, counted in
    the answer, and logged once per report; the rows the server already has
    for a name held more than once are dropped (#4133).
    """
    server, _ = auth
    if not body.zones:
        return {"updated": 0, "skipped": 0}
    # Database time, as ``DNSZone.modified_at`` is: ``_bind9_group_floor``
    # compares the two, and the API's clock may not be the database's.
    now = await db.scalar(select(func.now()))

    # #1408 — zone names are stored with the trailing dot, and the lookup
    # stripped it from the reported names only, so it matched nothing: every
    # report was dropped behind a 200 and every server read "never reported".
    # Both sides are compared without it now, and only within this server's
    # group: another group's zone of the same name is another zone.
    def _key(name: str) -> str:
        return name.rstrip(".").lower()

    # #1929 — lock in ``row_locks`` order before reading anything to write:
    # this server's state rows, then the server row (``FOR KEY SHARE``, which
    # waits only for a group move in progress). A move deletes the state rows
    # and changes the group; read before it, the flush below updated a row
    # that was gone (StaleDataError) and the report recorded serials for the
    # zones of a group the server had left. Locked first, the deleted rows
    # are not returned and the zones are looked up in the group it is in now.
    await lock_zone_state_rows(db, DNSServerZoneState.server_id == server.id)
    group_id = await lock_server_key_share(db, server.id)
    if group_id is None:
        raise HTTPException(status_code=404, detail="Server not found")

    res = await db.execute(
        select(DNSZone).where(
            DNSZone.group_id == group_id,
            DNSZone.deleted_at.is_(None),
            func.lower(func.rtrim(DNSZone.name, ".")).in_({_key(e.zone_name) for e in body.zones}),
        )
    )
    zones_by_key: dict[str, list[DNSZone]] = {}
    for z in res.scalars().all():
        zones_by_key.setdefault(_key(z.name), []).append(z)

    # A zone the bundle renders into several views is reported once per view:
    # one zone, its last report wins.
    serial_by_zone: dict[uuid.UUID, int] = {}
    unknown: list[str] = []
    ambiguous: list[str] = []
    ambiguous_zone_ids: set[uuid.UUID] = set()
    for entry in body.zones:
        matches = zones_by_key.get(_key(entry.zone_name), [])
        if len(matches) == 1:
            serial_by_zone[matches[0].id] = entry.serial
        else:
            (ambiguous if matches else unknown).append(entry.zone_name)
            ambiguous_zone_ids.update(m.id for m in matches)

    # #4133 — a row written while the name was held once is the serial of one
    # copy as it was then. Once a second view holds the name the report cannot
    # say whose serial it is, so nothing refreshes the row and the drift
    # report reads that copy ``behind`` for good after its next change. Drop
    # it: with no stored serial the report falls back to the records.
    if ambiguous_zone_ids:
        stale = sa_delete(DNSServerZoneState).where(
            DNSServerZoneState.server_id == server.id,
            DNSServerZoneState.zone_id.in_(ambiguous_zone_ids),
        )
        if server.last_config_etag is None:
            # #7319 — not yet sent the restored copies: they stay awaited (below).
            stale = stale.where(not_(DNSServerZoneState.is_awaited()))
        await db.execute(stale)

    # #7319 — after a restore, what the server served before it wrote the restored
    # zones says nothing about them: not that it is in sync, and not a serial to
    # adopt. It has written one when it was sent the restored rows and serves the
    # serial the restore awaits, or a later one.
    awaited = await db.scalars(
        select(DNSServerZoneState).where(
            DNSServerZoneState.server_id == server.id, DNSServerZoneState.is_awaited()
        )
    )
    early = [
        st.zone_id
        for st in awaited
        if st.zone_id in serial_by_zone
        and (
            server.last_config_etag is None
            or _serial_ahead(st.awaited_serial or 0, serial_by_zone[st.zone_id])
        )
    ]
    for zone_id in early:
        del serial_by_zone[zone_id]

    # #1968 — a PowerDNS server never serves a serial below the one it already
    # held (the agent floors it), so after the upgrade to a build that owns the
    # serial it can serve one AHEAD of ours. Left as it is, our next bump (a
    # small step from the lower number) is below what the server holds and the
    # agent floors it again, so the zone never reads in sync and every change
    # costs a floor. Move ours up to the one it serves: forward only (RFC 1982),
    # primary zones only.
    #
    # #5297 — BIND9 too, in the one place it cannot be avoided: named numbers
    # every RFC 2136 update that carries no later SOA itself, so a change that
    # still reaches it in several updates (one over ~60 KB, a failed batch
    # replayed op by op) is served past the target, and no serial is free
    # between them to set explicitly. Every agent server of a BIND9 group is
    # sent the same ops, so the zone takes the LOWEST serial the group serves
    # (``_bind9_group_floor``): no server is then below it, and a server above
    # it has every change already. An inline-signed zone serves the signed
    # copy's serial, which signing moves on its own: never adopted. Only an
    # agent that reports the serial named serves (#2835) is read this way.
    adopts_served_serial = server.driver == "powerdns" or (
        server.driver == "bind9" and server.agent_reports_served_serials
    )
    zone_by_id = {z.id: z for zs in zones_by_key.values() for z in zs}
    candidates = sorted(
        zid
        for zid, serial in serial_by_zone.items()
        if adopts_served_serial
        and zid in zone_by_id
        and (zone_by_id[zid].zone_type or "primary") == "primary"
        and not (server.driver == "bind9" and zone_by_id[zid].dnssec_enabled)
        and _serial_ahead(serial, int(zone_by_id[zid].last_serial or 0))
    )
    if candidates:
        # Locked and read again: a record write bumping the serial, or another
        # server's report adopting one, may have committed since the read
        # above. Two reports of one zone then adopt once, and neither writes a
        # serial below what the other (or the bump) left.
        await lock_zone_rows(db, candidates)
        await db.execute(
            select(DNSZone)
            .where(DNSZone.id.in_(candidates))
            .execution_options(populate_existing=True)
        )
        to_adopt = {zid: serial_by_zone[zid] for zid in candidates}
        if server.driver == "bind9":
            to_adopt = await _bind9_group_floor(db, server.id, group_id, zone_by_id, to_adopt)
        adopted: list[dict[str, Any]] = []
        today_base = int(datetime.now(UTC).strftime("%Y%m%d")) * 100
        for zone_id, serial in to_adopt.items():
            zone_row = zone_by_id[zone_id]
            ours = int(zone_row.last_serial or 0)
            if not _serial_ahead(serial, ours):
                continue
            # Bounded, because the number comes from an agent: one that is
            # wrong (or compromised) could otherwise push the zone to the top
            # of the signed 32-bit ``last_serial`` column, where the next bump
            # (``compute_next_serial`` adds 1) overflows it and every write to
            # the zone fails. A served serial is at most a few changes past
            # ours, or past today's ``YYYYMMDD00`` (PowerDNS's own DEFAULT
            # rewrite before the upgrade), so a year of ``YYYYMMDDNN``
            # headroom above the later of the two is generous for any real
            # report and keeps the column a century from its limit.
            ceiling = max(ours, today_base) + _SERIAL_ADOPT_HEADROOM
            if serial > min(ceiling, _SERIAL_ADOPT_MAX):
                logger.warning(
                    "dns_zone_serial_adoption_refused",
                    zone=zone_row.name,
                    server_id=str(server.id),
                    ours=ours,
                    reported=serial,
                    ceiling=min(ceiling, _SERIAL_ADOPT_MAX),
                )
                continue
            zone_row.last_serial = serial
            if ours == 0 and serial == 1:
                # A zone we have never numbered (created at 0) that the agent
                # created at its own placeholder serial 1. Bookkeeping, not a
                # divergence: adopted without an audit row, or every new zone
                # on a PowerDNS group would write one.
                continue
            adopted.append(
                {"zone": zone_row.name, "from": ours, "to": serial, "zone_id": str(zone_id)}
            )
        for a in adopted:
            db.add(
                AuditLog(
                    user_display_name="system:dns-agent",
                    auth_source="system",
                    action="dns.zone.serial_adopted",
                    resource_type="dns_zone",
                    resource_id=a["zone_id"],
                    resource_display=a["zone"],
                    new_value={
                        "server_id": str(server.id),
                        "previous_serial": a["from"],
                        "serial": a["to"],
                        "reason": (
                            "the PowerDNS server serves a later serial than the control plane"
                            if server.driver == "powerdns"
                            else "every BIND9 server of the group serves this serial or a "
                            "later one, ahead of the control plane"
                        ),
                    },
                    result="success",
                )
            )

    for zone_id, serial in serial_by_zone.items():
        # Upsert: look up existing row, update or insert.
        existing_res = await db.execute(
            select(DNSServerZoneState).where(
                DNSServerZoneState.server_id == server.id,
                DNSServerZoneState.zone_id == zone_id,
            )
        )
        row = existing_res.scalar_one_or_none()
        if row is None:
            row = DNSServerZoneState(
                server_id=server.id,
                zone_id=zone_id,
                current_serial=serial,
                reported_at=now,
            )
            db.add(row)
        else:
            row.current_serial = serial
            row.reported_at = now

    if unknown or ambiguous or early:
        logger.info(
            "dns_agent_zone_state_skipped",
            server=str(server.id),
            unknown=sorted(set(unknown))[:20],
            ambiguous=sorted(set(ambiguous))[:20],
            from_before_a_restore=len(early),
        )
    await db.commit()
    return {
        "updated": len(serial_by_zone),
        "skipped": len(unknown) + len(ambiguous) + len(early),
    }


class SecondaryStateEntry(BaseModel):
    """One secondary / stub zone's receiving-side state (#4732). Every field
    but the name is optional: a zone that has not transferred has no serial
    and no expiry, and that is reported as ``null``, not as a made-up value."""

    zone_name: str = Field(min_length=1, max_length=512)
    # False: named has dropped its copy (expired, or never transferred) and
    # answers SERVFAIL; nothing else is then reported.
    loaded: bool = True
    serial: int | None = Field(default=None, ge=0, le=2**32 - 1)
    expires_at: datetime | None = None
    next_refresh_at: datetime | None = None
    last_loaded_at: datetime | None = None
    soa_refresh: int | None = Field(default=None, ge=0, le=2**31 - 1)
    soa_retry: int | None = Field(default=None, ge=0, le=2**31 - 1)
    soa_expire: int | None = Field(default=None, ge=0, le=2**31 - 1)


class SecondaryStateReport(BaseModel):
    zones: list[SecondaryStateEntry] = Field(max_length=20000)


class SecondaryStateAck(BaseModel):
    """How many of a secondary-state report's zones were stored (#4732)."""

    updated: int
    skipped: int


@router.post("/secondary-state", response_model=SecondaryStateAck)
async def agent_secondary_state(
    body: SecondaryStateReport,
    db: DB,
    auth: tuple[DNSServer, dict[str, Any]] = Depends(_auth_agent),
) -> dict[str, int]:
    """Agents POST, per secondary / stub zone they hold, when the copy
    expires and is next due a refresh and the SOA timers it runs on (#4732).

    A full snapshot each time; upserted by ``(server_id, zone_id)`` into
    ``dns_secondary_zone_state``. Names are matched among the live zones of
    the reporting server's group, as zone-state does; a name the group does
    not hold, holds more than once (one zone per view), or holds as a zone
    the server does not receive by transfer is skipped and counted.
    """
    server, _ = auth
    now = datetime.now(UTC)
    if not body.zones:
        return {"updated": 0, "skipped": 0}

    def _key(name: str) -> str:
        return name.rstrip(".").lower()

    # Waits only for a group move in progress, and returns the group as it is
    # now (row_locks, step 3): a report must not land for the group the
    # server has just left.
    group_id = await lock_server_key_share(db, server.id)
    if group_id is None:
        raise HTTPException(status_code=404, detail="Server not found")

    res = await db.execute(
        select(DNSZone).where(
            DNSZone.group_id == group_id,
            DNSZone.deleted_at.is_(None),
            func.lower(func.rtrim(DNSZone.name, ".")).in_({_key(e.zone_name) for e in body.zones}),
        )
    )
    zones_by_key: dict[str, list[DNSZone]] = {}
    for z in res.scalars().all():
        zones_by_key.setdefault(_key(z.name), []).append(z)

    entries: dict[uuid.UUID, SecondaryStateEntry] = {}
    skipped = 0
    for entry in body.zones:
        matches = zones_by_key.get(_key(entry.zone_name), [])
        if len(matches) != 1 or (matches[0].zone_type or "primary") not in SECONDARY_ZONE_TYPES:
            skipped += 1
            continue
        entries[matches[0].id] = entry

    existing = {
        r.zone_id: r
        for r in (
            await db.execute(
                select(DNSSecondaryZoneState)
                .where(
                    DNSSecondaryZoneState.server_id == server.id,
                    DNSSecondaryZoneState.zone_id.in_(list(entries)),
                )
                .order_by(DNSSecondaryZoneState.id)
                .with_for_update()
            )
        )
        .scalars()
        .all()
    }
    for zone_id, e in entries.items():
        row = existing.get(zone_id)
        if row is None:
            row = DNSSecondaryZoneState(server_id=server.id, zone_id=zone_id)
            db.add(row)
        if not e.loaded:
            # Keep what the last good report said (serial, timers) and close
            # the clock: a dropped copy is expired as of now, whatever its
            # expiry said. A zone that never had one stays "never transferred".
            if row.expires_at is not None:
                row.expires_at = min(row.expires_at, now)
            row.next_refresh_at = None
            row.reported_at = now
            continue
        row.serial = e.serial
        row.expires_at = e.expires_at
        row.next_refresh_at = e.next_refresh_at
        row.last_loaded_at = e.last_loaded_at
        row.soa_refresh = e.soa_refresh
        row.soa_retry = e.soa_retry
        row.soa_expire = e.soa_expire
        row.reported_at = now
    await db.commit()
    return {"updated": len(entries), "skipped": skipped}


class DNSKeyReport(BaseModel):
    """One DNSSEC key's public state (issue #49 — BIND9 ``rndc dnssec
    -status``). No private material; BIND owns + rotates the keys."""

    key_tag: int
    key_type: str = "zsk"  # ksk | zsk | csk
    algorithm: int = 0
    state: str = "unknown"
    ds_records: list[str] = []
    timing: dict[str, Any] = {}


class DNSSECStateReport(BaseModel):
    """One zone's DNSSEC state, posted by the agent after signing.

    ``ds_records`` is the zone-level DS rrset the operator copies into the
    parent registrar verbatim (empty = unsigned). ``keys`` is the optional
    per-key breakdown BIND9 agents report from ``rndc dnssec -status``
    (issue #49) and PowerDNS agents from ``GET .../cryptokeys`` (#4604).
    An agent that does not report keys omits the field.
    """

    zone_name: str
    ds_records: list[str]
    keys: list[DNSKeyReport] = []


class DNSSECStateBatch(BaseModel):
    zones: list[DNSSECStateReport]


class IngestedRecord(BaseModel):
    """One record the agent read back off a live dynamic zone (issue #641)."""

    name: str  # relative label, "@" = apex
    record_type: str
    value: str
    ttl: int | None = None
    priority: int | None = None
    weight: int | None = None
    port: int | None = None


class IngestedRecordsReport(BaseModel):
    """The *complete* current external record set for one dynamic zone.

    The agent sends everything it found on-wire that isn't in the shipped
    bundle; the control plane reconciles its ``ddns_external`` mirror rows
    to match (add new, drop vanished), skipping anything a managed record
    or the daemon owns. See ``app.services.dns.ingest``.
    """

    zone_name: str
    records: list[IngestedRecord] = []
    # The view whose copy of the zone the agent read, when it could address
    # one (a BIND9 agent signs each view's transfer with that view's own
    # transfer key, which selects exactly that view). None from an agent that
    # read the zone without naming a view: an agent built before this field,
    # a PowerDNS agent, or a group whose views carry no transfer key.
    view_name: str | None = None


@router.post("/ingested-records")
async def agent_ingested_records(
    body: IngestedRecordsReport,
    db: DB,
    auth: tuple[DNSServer, dict[str, Any]] = Depends(_auth_agent),
) -> dict[str, Any]:
    """Ingest externally-injected DDNS records back into the control plane.

    Alt.1 of issue #641's drift solution: records a third-party writer
    (AD DC, DHCP server) injected over RFC 2136 live only in the daemon
    journal; the agent AXFRs them and posts them here so they become
    UI/IPAM-visible + survive a full re-render. Gated on the zone actually
    having ``dynamic_update_enabled`` (defense-in-depth against a
    misbehaving agent) and scoped to the posting server's group. In a group
    with several agent servers a learned record is also queued to the
    other servers, and the report is read as a change since that server's
    previous one rather than as the zone's whole truth (#2654; see
    ``app.services.dns.ingest``). Under split-horizon a report is filed only
    under the zone row whose copy it read (``_ingest_target_zone``).
    """
    from app.services.dns.ingest import IncomingRecord  # noqa: PLC0415

    server, _ = auth
    zone_name = body.zone_name.rstrip(".")
    # Match either stored form (with/without trailing dot). Under split-horizon
    # the same name can exist once per view, each copy its own zone row with
    # its own records, so which row a report belongs to is decided by the view
    # whose copy the agent read, never by row order.
    candidates = list(
        (
            await db.execute(
                select(DNSZone).where(
                    DNSZone.group_id == server.group_id,
                    DNSZone.name.in_([zone_name + ".", zone_name]),
                    DNSZone.deleted_at.is_(None),
                )
            )
        )
        .scalars()
        .all()
    )
    if not candidates:
        # Zone unknown to the control plane (deleted, or agent serving a
        # stale bundle). Silently accept — the next bundle drops it.
        return {"zone": zone_name, "skipped": "unknown_zone"}
    zone, skipped = await _ingest_target_zone(db, candidates, body.view_name)
    if zone is None:
        logger.info(
            "dns_ingest_report_not_filed",
            server_id=str(server.id),
            zone=zone_name,
            view=body.view_name,
            candidates=len(candidates),
            reason=skipped,
        )
        return {"zone": zone_name, "skipped": skipped}
    if not zone.dynamic_update_enabled:
        return {"zone": zone_name, "skipped": "dynamic_update_disabled"}
    if await awaits_restored_zones(db, server.id, zone.id):
        # #7319 — it still serves the zone from before the restore, and would bring
        # those records back. Its report after it wrote the restored one counts.
        return {"zone": zone_name, "skipped": "awaiting_restored_zone"}
    report_view_id, stamp_view = await _ingest_report_view(db, server, zone, body.view_name)

    incoming = [
        IncomingRecord(
            name=r.name,
            record_type=r.record_type,
            value=r.value,
            ttl=r.ttl,
            priority=r.priority,
            weight=r.weight,
            port=r.port,
        )
        for r in body.records
    ]
    # #2654 — in a group with several agent servers the reconcile also queues
    # record ops to the reporter's peers (or to the reporter, when it is
    # behind). The agent router has no ``wake_publishing`` dependency, so open
    # a collector here: the wake goes out after the commit below, and the
    # peers apply the op on their next poll instead of the 12 s safety tick.
    async with collecting_wakes():
        summary = await _reconcile_and_audit(
            db, server, zone, zone_name, incoming, report_view_id, stamp_view
        )
    return {"zone": zone_name, **summary}


# (server id, zone id) pairs already warned about by ``_ingest_report_view``.
_REPORT_WITHOUT_VIEW_WARNED: set[tuple[uuid.UUID, uuid.UUID]] = set()


async def _ingest_report_view(
    db: AsyncSession, server: DNSServer, zone: DNSZone, view_name: str | None
) -> tuple[uuid.UUID | None, bool]:
    """The operator view whose copy of ``zone`` a filed report was read from,
    and whether new mirror rows are stamped with it.

    Under split-horizon each view loads its own copy of a dynamic zone, and an
    RFC 2136 write lands in one copy only. A mirror row with no view renders
    into every copy, so a record written through one view would be answered to
    every other view's clients. So when the zone renders into more than one
    view, a new mirror row carries the view the report was read from. In one
    view, or with no views, it stays unscoped (the same answer either way).

    A report naming no view comes from an agent built before the view field.
    It keeps today's behaviour (unscoped rows, every mirror row in play); for a
    zone in several views that is logged, since its rows render into all of
    them until the agent is upgraded.
    """
    holding = await zone_holding_views(db, zone)
    if view_name is None:
        if len(holding) > 1:
            # The agent reports every dynamic zone every few minutes, so warn
            # once per server and zone in this process, then log at debug.
            warned = (server.id, zone.id)
            log_fn = logger.debug if warned in _REPORT_WITHOUT_VIEW_WARNED else logger.warning
            _REPORT_WITHOUT_VIEW_WARNED.add(warned)
            log_fn(
                "dns_ingest_report_without_view",
                server_id=str(server.id),
                zone=zone.name,
                views=[vd["name"] for vd in holding],
            )
        return None, False
    vd = next((v for v in holding if v["name"] == view_name), None)
    if vd is None or vd["kind"] != "operator":
        # A geo view (no stored view to scope a row to): only a group with no
        # operator views reads from one, and its rows carry no view anyway.
        return None, False
    return vd["id"], len(holding) > 1


async def _ingest_target_zone(
    db: AsyncSession, candidates: list[DNSZone], view_name: str | None
) -> tuple[DNSZone | None, str | None]:
    """The zone row an ingest report is filed under, or ``(None, reason)``.

    A report that names no view is filed only when the group holds one row of
    that name, so every copy the agent could have read is a copy of that row.
    With two or more rows (the name in several views) an unnamed report could
    be any view's copy: filing it under one of them would mirror one view's
    records into another view's zone, where that view's clients are answered
    them. So it is not filed at all.

    A report that names a view is filed under the row whose copy the control
    plane reads from that view (``transfer_view_name``, the rule drift and
    sync-with-servers use). That is at most one row, because a view holds one
    copy of a name. A shared zone is rendered into several views; only the
    report from its one read view is filed, so the views' copies do not take
    turns overwriting its mirror rows. A report naming any other view, or a
    view the group no longer renders, is not filed, and neither is one that
    two rows would claim.
    """
    if view_name is None:
        if len(candidates) == 1:
            return candidates[0], None
        return None, "view_ambiguous"
    read_here = [z for z in candidates if await transfer_view_name(db, z) == view_name]
    if len(read_here) == 1:
        return read_here[0], None
    # Two rows read from one view is a placement the #2275 guard refuses; a
    # row stored before it is not guessed between either.
    return None, ("view_ambiguous" if read_here else "view_not_read")


async def _reconcile_and_audit(
    db: AsyncSession,
    server: DNSServer,
    zone: DNSZone,
    zone_name: str,
    incoming: list[Any],
    report_view_id: uuid.UUID | None = None,
    stamp_view: bool = False,
) -> dict[str, Any]:
    from app.services.dns.ingest import (  # noqa: PLC0415
        reconcile_external_records,
        to_summary,
    )
    from app.services.dns.server_resync import complete_deferred_resync  # noqa: PLC0415

    result = await reconcile_external_records(
        db,
        zone,
        incoming,
        server=server,
        report_view_id=report_view_id,
        stamp_view=stamp_view,
    )
    summary: dict[str, Any] = dict(to_summary(result))
    # #2654 — a re-enabled server's #2281 re-render waits for this: once it
    # has reported every dynamic zone, what it learned while disabled is in
    # the database, and the re-render keeps it instead of wiping it.
    if await complete_deferred_resync(db, server):
        summary["zone_resync"] = "released"
    if result.mode == "disabled_reporter":
        summary["skipped"] = "server_disabled"
    if summary["added"] or summary["removed"]:
        # One summarising row per batch (not per record): an external writer
        # churning records would otherwise flood audit_log. Names are capped.
        cap = 50
        db.add(
            AuditLog(
                user_display_name="system:dns-agent",
                auth_source="system",
                action="dns.record.external_ingest",
                resource_type="dns_zone",
                resource_id=str(zone.id),
                resource_display=zone_name,
                old_value=(
                    {"removed_records": result.removed_records[:cap]} if result.removed else None
                ),
                new_value={
                    "server_id": str(server.id),
                    "server": server.name,
                    "mode": result.mode,
                    **summary,
                    "added_records": result.added_records[:cap],
                    "truncated": max(result.added, result.removed) > cap,
                },
                result="success",
            )
        )
        logger.info(
            "dns_ingested_external_records",
            server_id=str(server.id),
            zone=zone_name,
            **summary,
        )
    await db.commit()
    return summary


@router.post("/dnssec-state")
async def agent_dnssec_state(
    body: DNSSECStateBatch,
    db: DB,
    auth: tuple[DNSServer, dict[str, Any]] = Depends(_auth_agent),
) -> dict[str, int]:
    """Agents POST DS-record state per zone after a signing change
    (issue #127, Phase 3c.fe).

    Updates ``DNSZone.dnssec_ds_records`` + ``dnssec_synced_at`` so
    the operator-facing zone-edit page can render the DS rrset
    without round-tripping the agent on every page load.

    Empty ``ds_records`` = the zone was just unsigned; we clear the
    cache so the UI doesn't display stale records the parent zone
    no longer trusts.

    Unknown zone names are silently skipped (deleted between sign
    and report) — same fail-soft semantic as ``/zone-state``.
    """
    reporter, _ = auth
    now = datetime.now(UTC)
    updated = 0

    if not body.zones:
        return {"updated": 0}

    # #1762 — on a group with several agent servers each signs with its own
    # keys, so their DS/key reports disagree and the last writer used to win,
    # flapping the DS the UI shows. Keep one server's report: the primary's,
    # or the oldest signer's when no signer is primary (see
    # ``dnssec_signers.is_ds_reporter``). Multi-signer groups are refused for
    # new signing, so this only governs zones signed before that rule and
    # agents that auto-registered into a signed group.
    if not await dnssec_signers.is_ds_reporter(db, reporter):
        return {"updated": 0}

    # DNSZone.name is stored *with* the trailing dot in the DB
    # (per ZoneCreate.ensure_trailing_dot validator). The agent
    # ships fully-qualified names that already carry the dot; we
    # build both forms in the IN-clause so the lookup matches
    # regardless of whether the agent normalised before sending,
    # then key the dict by the canonical (trailing-dot) form.
    name_set: set[str] = set()
    for e in body.zones:
        n = e.zone_name
        name_set.add(n)
        name_set.add(n.rstrip("."))
        if not n.endswith("."):
            name_set.add(n + ".")
    res = await db.execute(
        select(DNSZone).where(DNSZone.name.in_(name_set), DNSZone.group_id == reporter.group_id)
    )
    zones_by_name: dict[str, DNSZone] = {z.name.rstrip("."): z for z in res.scalars().all()}

    for entry in body.zones:
        zone = zones_by_name.get(entry.zone_name.rstrip("."))
        if zone is None:
            continue
        # #4566 — a signed zone whose DS set moved: the server generated new
        # keys (a zone re-created after a lost volume or on a replaced node
        # is signed afresh; a KSK rollover). The parent still holds the old
        # DS, so the change is recorded for the DNSSEC card and the audit
        # log. The first DS after signing, and an unsign, are not a change.
        old_ds = [str(d) for d in zone.dnssec_ds_records or []]
        if old_ds and entry.ds_records and set(old_ds) != set(entry.ds_records):
            logger.warning(
                "dns_zone_dnssec_ds_changed",
                zone=zone.name,
                server_id=str(reporter.id),
                replaced=not set(old_ds) & set(entry.ds_records),
            )
            db.add(
                AuditLog(
                    user_display_name="system:dns-agent",
                    auth_source="system",
                    action=dnssec_signers.DS_CHANGED_AUDIT_ACTION,
                    resource_type="dns_zone",
                    resource_id=str(zone.id),
                    resource_display=zone.name,
                    old_value={"ds_records": old_ds},
                    new_value={
                        "ds_records": list(entry.ds_records),
                        "server_id": str(reporter.id),
                        "server": reporter.name,
                        "warning": dnssec_signers.DS_CHANGED_WARNING,
                    },
                    result="success",
                )
            )
        zone.dnssec_ds_records = entry.ds_records or None
        zone.dnssec_synced_at = now
        # Per-key state (issue #49) — replace the zone's DNSKey rows wholesale
        # so the table mirrors the agent's latest ``rndc dnssec -status``.
        # ``keys`` PRESENT (even empty) replaces — so an unsign that reports
        # ``keys: []`` clears stale rows. ``keys`` OMITTED (PowerDNS agents)
        # leaves existing rows untouched.
        if "keys" in entry.model_fields_set:
            await db.execute(sa_delete(DNSKey).where(DNSKey.zone_id == zone.id))
            for k in entry.keys:
                db.add(
                    DNSKey(
                        zone_id=zone.id,
                        key_tag=k.key_tag,
                        key_type=k.key_type,
                        algorithm=k.algorithm,
                        state=k.state,
                        ds_records=k.ds_records or None,
                        timing=k.timing or None,
                        reported_at=now,
                    )
                )
        updated += 1

    await db.commit()
    return {"updated": updated}


class DNSZoneMetric(BaseModel):
    """One selected zone's counter deltas within a metric report (#5974)."""

    view: str = Field(default="", max_length=255)
    zone: str = Field(min_length=1, max_length=255)
    queries: int = 0
    noerror: int = 0
    nxdomain: int = 0
    servfail: int = 0


class DNSMetricReport(BaseModel):
    """One time-bucketed sample of BIND9 query counters.

    Agents report *deltas* (the difference between two consecutive
    polls of the statistics-channels endpoint), already bucketed to
    whatever cadence the agent runs at (default 60 s). That keeps
    counter resets on daemon restart from back-propagating into the
    stored time series — the agent absorbs them.
    """

    bucket_at: datetime
    queries_total: int = 0
    noerror: int = 0
    nxdomain: int = 0
    servfail: int = 0
    recursion: int = 0
    rate_dropped: int = 0
    rate_slipped: int = 0
    # Absent from an agent older than #5974, and while no zone is selected.
    zones: list[DNSZoneMetric] = Field(default_factory=list, max_length=100_000)
    batch_id: BatchId = None


class DNSMetricsAck(IngestAck):
    """Response for ``POST /dns/agents/metrics``."""


@router.post("/metrics", response_model=DNSMetricsAck)
async def agent_metrics(
    body: DNSMetricReport,
    db: DB,
    auth: tuple[DNSServer, dict[str, Any]] = Depends(_auth_agent),
) -> dict[str, Any]:
    """Ingest one sample row, accumulating into ``(server_id, bucket_at)``.

    A second report for a bucket that already exists is ADDED to it rather
    than replacing it — the same fix #980 made on the DHCP side. These are
    counter deltas over disjoint intervals, and the agent floors
    ``bucket_at`` to the minute while its own interval is 60 s ± 3 s of
    jitter, so roughly one bucket in forty receives two genuinely different
    deltas; the old last-write-wins overwrite silently discarded one of them.

    Accumulating is only safe because a *retried* body is no longer a second
    delta: since #1077 the agent spools a failed POST and replays it with the
    same ``batch_id``, and a replay of a batch already committed is answered
    as a duplicate before anything is added. A body with no ``batch_id`` (an
    agent older than #1077, which never retries a metric POST) accumulates
    unconditionally. Counters that arrive negative (e.g. a buggy agent) are
    clamped to zero so the dashboard can't render impossible dips.
    """
    server, _ = auth
    if not await claim_batch(db, server_id=server.id, batch_id=body.batch_id, stream="dns.metrics"):
        return duplicate_response()
    counters: dict[str, int | None] = {
        "queries_total": max(0, body.queries_total),
        "noerror": max(0, body.noerror),
        "nxdomain": max(0, body.nxdomain),
        "servfail": max(0, body.servfail),
        "recursion": max(0, body.recursion),
        "rate_dropped": max(0, body.rate_dropped),
        "rate_slipped": max(0, body.rate_slipped),
    }
    await add_counters(
        db, DNSMetricSample, server_id=server.id, bucket_at=body.bucket_at, counters=counters
    )
    if body.zones:
        await record_zone_samples(db, server, body.bucket_at, [z.model_dump() for z in body.zones])
    await db.commit()
    return {"status": "ok", "duplicate": False}


# ── Query log ingestion ──────────────────────────────────────────────


class QueryLogBatch(BaseModel):
    """Batch of raw BIND9 query log lines pushed by the agent.

    The agent tails the configured query log file (default
    ``/var/log/named/queries.log``), collects up to ~200 lines or 5 s
    worth of activity, and POSTs them here. The control plane parses
    each line into structured fields and inserts.

    Replays are idempotent per batch (#1077): the agent spools a batch the
    control plane did not acknowledge and replays it with the same
    ``batch_id``, and a batch already committed under that id is answered
    as a duplicate without inserting anything. That is the dedupe the
    issue asked for — keyed on the batch rather than on the row's
    ``(ts, client, qname, qtype)``, because a client legitimately repeats
    an identical query inside one second and a row-level key would erase
    real traffic. A body without ``batch_id`` (a pre-#1077 agent) is not
    deduplicated, as before.
    """

    lines: list[str]
    batch_id: BatchId = None
    #: Query-log sampling (#4730). ``sample_rate`` is the 1-in-N the agent
    #: applied; ``exact`` lists the indices of ``lines`` it kept regardless
    #: (errors), each standing for one query; ``counters`` are exact figures
    #: for every query it saw, shipped or not. A pre-#4730 agent sends none of
    #: the three, which reads as "every query was shipped".
    sample_rate: int = Field(default=1, ge=1, le=100_000)
    exact: list[int] = Field(default_factory=list, max_length=1000)
    counters: QueryLogCounters | None = None


class QueryLogAck(IngestAck):
    """Response for ``POST /dns/agents/query-log-entries``."""

    inserted: int = 0
    rpz_inserted: int = 0
    #: Zone-transfer events stored from the ``xfer-out`` / ``security`` lines (#4495).
    transfers_inserted: int = 0
    responses_matched: int = 0
    responses_unmatched: int = 0
    dropped: int = 0
    #: Query lines older than the control plane's own query-log retention
    #: (``PlatformSettings.log_retention_hours``, #2273) — skipped rather than
    #: inserted into a table the nightly prune would empty straight away.
    expired: int = 0
    #: Counter rows added or incremented from the batch's ``counters`` (#4730).
    counters_stored: int = 0


@router.post("/query-log-entries", response_model=QueryLogAck)
async def agent_query_log_entries(
    body: QueryLogBatch,
    db: DB,
    auth: tuple[DNSServer, dict[str, Any]] = Depends(_auth_agent),
) -> dict[str, Any]:
    """Ingest a batch of query-log lines from the agent.

    The ingest is driver-aware: BIND9 lines go through
    ``bind9_parser`` (RFC 5424 + BIND's ``query: ...`` body), and
    PowerDNS lines go through ``pdns_parser`` (``Remote ip:port
    wants 'qname|qtype'`` shape). Both parsers normalise into the
    shared :class:`ParsedQueryLine` dataclass so this endpoint
    stays driver-agnostic past the dispatch.

    Capped at 1000 lines per request to keep individual transactions
    bounded. Anything beyond is dropped with a count returned so the
    agent can log + alert.

    Lines that the parser couldn't pull a ``qname`` out of are
    silently dropped — pdns mixes startup banners + status messages
    into the same stderr stream the agent captures, so non-query
    lines are expected and stored as noise without filling the DB.

    Query lines whose own timestamp is older than the query-log retention
    window are counted as ``expired`` and not inserted (#1077): a replay of
    a long outage's backlog would otherwise write rows the nightly prune
    deletes on its next run. The agent drops by spool age too; this is the
    server-side belt. A line with no parseable timestamp is stamped with
    the arrival time by the parser and is therefore never expired. RPZ
    hits are exempt — they are kept for 30 days, not 24 h.
    """
    from app.services.logs import bind9_parser, pdns_parser  # noqa: PLC0415

    server, _ = auth
    if not await claim_batch(
        db, server_id=server.id, batch_id=body.batch_id, stream=QUERY_LOG_STREAM
    ):
        return duplicate_response(inserted=0)
    if server.driver == "powerdns":
        parse_fn = pdns_parser.parse_query_line
    else:
        # BIND9 (and any future driver until it ships its own parser)
        # stays on the BIND parser. Mismatched-driver lines just won't
        # parse and end up as noise rows the operator can ignore.
        parse_fn = bind9_parser.parse_query_line

    # RPZ hits are per-client domain-lookup history kept for 30 days —
    # longer than the 24 h query log they are carved out of — so they are
    # gated on the SAME default-off module that gates every reader
    # (``require_module`` on the router include, ``module=`` on every MCP
    # tool, the rollup task's own check). That module is default-off on
    # privacy grounds; without this check a default install would silently
    # accumulate data the operator never opted into and cannot view,
    # because the whole /dns-threat prefix 404s while it is disabled.
    #
    # Capability comes from the driver ABC rather than a driver-name
    # string (non-negotiable #10): bind9 advertises ``rpz: True`` and
    # powerdns ``False``, so a future agent-based driver is not silently
    # opted into BIND9 regex matching against its own log format.
    rpz_capable = False
    if await is_module_enabled(db, "security.dns_threat"):
        with contextlib.suppress(Exception):
            rpz_capable = bool(get_dns_driver(server.driver).capabilities().get("rpz"))

    # Response logging (#914) is BIND9-only and opt-in, but the flag that
    # decides it lives on the server group's options rather than here.
    # Keying off the driver's own capability instead of a driver-name
    # string keeps a future agent-based driver from being silently opted
    # into BIND9 line matching (non-negotiable #10); the parser's own
    # ``response:`` reject makes the probe cheap on every other line.
    response_capable = False
    with contextlib.suppress(Exception):
        response_capable = bool(get_dns_driver(server.driver).capabilities().get("response_log"))

    # Zone-transfer lines (#4495): the capability, not the driver name,
    # decides whether they are probed for, same as ``response_log``.
    xfer_capable = False
    with contextlib.suppress(Exception):
        xfer_capable = bool(get_dns_driver(server.driver).capabilities().get("xfer_log"))
    xfer_ctx = _TransferIngest(db, server) if xfer_capable else None

    capped = body.lines[:1000]
    dropped = max(0, len(body.lines) - len(capped))
    now = datetime.now(UTC)
    expired_cutoff = now - timedelta(hours=await log_retention_hours(db))
    inserted = 0
    expired = 0
    rpz_inserted = 0
    transfers_inserted = 0
    responses_matched = 0
    # Query rows added in THIS batch, keyed for the response line that
    # follows them microseconds later. named writes the pair together, so
    # the overwhelming majority of responses are matched here without
    # touching the database at all.
    pending: dict[tuple[str | None, int | None, str | None, str | None], DNSQueryLogEntry] = {}
    # Every query row this batch adds, in order: the log stream (#4545)
    # forwards them once the batch is committed.
    new_entries: list[DNSQueryLogEntry] = []
    # Responses whose question landed in an EARLIER batch — only possible
    # when the 1000-line cap or the shipper's own batch boundary fell
    # between the two lines. Resolved against the DB after the loop.
    deferred: list[bind9_parser.ParsedResponseLine] = []
    exact_idx = set(body.exact)
    for idx, raw in enumerate(capped):
        # RPZ policy hits (issue #699) ride the same channel as queries —
        # named logs them under its own ``rpz`` category, which the
        # BIND9 template points at ``queries_channel`` so no second
        # shipper is needed. They are tried FIRST because they do not
        # contain the ``: query: `` separator the query parser splits
        # on, so they would otherwise be dropped by the ``qname is
        # None`` guard below and the hit lost.
        #
        # PowerDNS has no equivalent category, so this is BIND9-only;
        # the parser returns None for every non-RPZ line, which makes
        # running it against pdns output harmless rather than
        # conditional.
        if rpz_capable:
            rpz = bind9_parser.parse_rpz_line(raw, fallback_ts=now)
            if rpz is not None:
                db.add(
                    DNSRPZHit(
                        server_id=server.id,
                        server_name=server.name,
                        ts=rpz.ts,
                        client_ip=rpz.client_ip,
                        qname=rpz.qname,
                        trigger=rpz.trigger,
                        policy=rpz.policy,
                        rpz_zone=rpz.rpz_zone,
                        raw=rpz.raw,
                    )
                )
                rpz_inserted += 1
                continue
        # Zone-transfer lines (issue #4495) ride the same channel too, from
        # named's ``xfer-out`` and ``security`` categories. Probed before the
        # query parser for the same reason RPZ is: they carry no
        # ``: query: `` separator and would be dropped as noise.
        if xfer_ctx is not None:
            xfer = bind9_parser.parse_transfer_line(raw, fallback_ts=now)
            if xfer is not None:
                if await xfer_ctx.add(xfer):
                    transfers_inserted += 1
                continue
        # Response lines (issue #914) ride the same channel as queries when
        # the operator enabled ``response_log_enabled``. They are tried
        # before the query parser because a response line carries no
        # ``: query: `` separator and would otherwise be dropped by the
        # ``qname is None`` guard below — losing the only record of what
        # the client was actually told. BIND9-only; the parser returns
        # None for every other shape, which makes running it against
        # pdns output harmless rather than conditional.
        if response_capable:
            resp = bind9_parser.parse_response_line(raw, fallback_ts=now)
            if resp is not None:
                row = pending.get(_correlation_key(resp))
                if row is not None:
                    row.rcode = resp.rcode
                    row.answer_count = resp.answer_count
                    responses_matched += 1
                else:
                    deferred.append(resp)
                continue
        parsed = parse_fn(raw, fallback_ts=now)
        if parsed is None or parsed.qname is None:
            continue
        if parsed.ts < expired_cutoff:
            expired += 1
            continue
        entry = DNSQueryLogEntry(
            server_id=server.id,
            server_name=server.name,
            ts=parsed.ts,
            client_ip=parsed.client_ip,
            client_port=parsed.client_port,
            qname=parsed.qname,
            qclass=parsed.qclass,
            qtype=parsed.qtype,
            flags=parsed.flags,
            view=parsed.view,
            raw=parsed.raw,
            # #4730 — what the row stands for. Kept-regardless lines are one
            # query; a sampled-in line stands for ``sample_rate`` of them.
            sample_rate=body.sample_rate,
            sample_weight=1 if idx in exact_idx else body.sample_rate,
            answer_source=getattr(parsed, "answer_source", None),
            answer_upstream=getattr(parsed, "answer_upstream", None),
        )
        db.add(entry)
        new_entries.append(entry)
        if response_capable:
            # Last writer wins: an ephemeral source port is effectively
            # unique per query, but a client that retries the identical
            # question from the same port would otherwise have its second
            # answer stamped onto its first row.
            pending[_correlation_key(parsed)] = entry
        inserted += 1

    # A sampled-in query whose response is an error is an always-kept row too
    # (the agent kept every such query): weight 1, not ``sample_rate``, or
    # errors would be counted twice over in the estimate.
    for entry in new_entries:
        if entry.rcode in ALWAYS_KEPT_RCODES:
            entry.sample_weight = 1
    deferred_matched = await _stamp_deferred_responses(db, server.id, deferred)
    counters_stored = (
        await store_counters(db, server.id, body.counters, now=now, cutoff=expired_cutoff)
        if body.counters is not None
        else 0
    )
    # Built before the commit (which expires the rows), after the in-batch
    # response correlation, so ``rcode`` is set where this batch knew it. A
    # response that arrives in a LATER batch stamps the stored row only: the
    # query was forwarded already, with ``rcode`` null.
    stream_events = (
        [log_stream_forward.dns_event(e, server.group_id) for e in new_entries]
        if new_entries and log_stream_forward.wants(log_stream_forward.DNS_QUERY_LOG)
        else []
    )
    await db.commit()
    log_stream_forward.submit(stream_events)
    return {
        "status": "ok",
        "inserted": inserted,
        "rpz_inserted": rpz_inserted,
        "transfers_inserted": transfers_inserted,
        "responses_matched": responses_matched + deferred_matched,
        # Reported rather than swallowed: a persistently non-zero count
        # means the correlation is failing, and the operator-visible
        # symptom of that is an rcode column that is quietly blank.
        "responses_unmatched": len(deferred) - deferred_matched,
        "dropped": dropped,
        "expired": expired,
        "counters_stored": counters_stored,
    }


def _is_loopback(addr: str) -> bool:
    try:
        return ipaddress.ip_address(addr).is_loopback
    except ValueError:
        return False


class _TransferIngest:
    """Stores the zone-transfer lines of one query-log batch (#4495).

    Resolves the zone once per (name, view) per batch: a transfer burst is
    many lines for few zones. ``zone_id`` stays NULL for a name this group
    does not hold, which is still evidence (a probe asks for zones nobody
    configured). BIND 9.20 logs the TSIG key on both lines of a signed
    transfer; the key seen on ``started`` is still remembered per client
    connection for an ``ended`` line from a build that omits it.
    """

    def __init__(self, db: AsyncSession, server: DNSServer) -> None:
        self.db = db
        self.server = server
        self._zones: dict[tuple[str, str | None], uuid.UUID | None] = {}
        self._keys: dict[tuple[str | None, int | None, str], str] = {}

    async def _zone_id(self, name: str, view: str | None) -> uuid.UUID | None:
        key = (name, view)
        if key in self._zones:
            return self._zones[key]
        rows = (
            await self.db.execute(
                select(DNSZone.id, DNSView.name)
                .select_from(DNSZone)
                .outerjoin(DNSView, DNSView.id == DNSZone.view_id)
                .where(DNSZone.group_id == self.server.group_id)
                .where(func.lower(DNSZone.name) == name)
                .where(DNSZone.deleted_at.is_(None))
                .order_by(DNSZone.created_at)
            )
        ).all()
        zone_id: uuid.UUID | None = None
        for zid, vname in rows:
            if view is not None and vname == view:
                zone_id = zid
                break
        if zone_id is None and rows and (view is None or len(rows) == 1):
            zone_id = rows[0][0]
        self._zones[key] = zone_id
        return zone_id

    async def add(self, x: ParsedTransferLine) -> bool:
        # The agent's own ingest worker AXFRs dynamic zones over loopback
        # (#641) on a timer; stored, those would bury every real transfer.
        # A loopback REFUSAL is still kept: that is a misconfiguration.
        if x.result != "refused" and x.client_ip and _is_loopback(x.client_ip):
            return False
        conn = (x.client_ip, x.client_port, x.zone_name)
        tsig = x.tsig_key
        if x.result == "started" and tsig:
            self._keys[conn] = tsig
        elif tsig is None:
            tsig = self._keys.get(conn)
        self.db.add(
            DNSZoneTransferEvent(
                server_id=self.server.id,
                server_name=self.server.name,
                zone_id=await self._zone_id(x.zone_name, x.view),
                zone_name=x.zone_name,
                view=x.view,
                ts=x.ts,
                client_ip=x.client_ip,
                client_port=x.client_port,
                transfer_type=x.transfer_type,
                result=x.result,
                tsig_key=tsig,
                serial=x.serial,
                bytes_sent=x.bytes_sent,
                raw=x.raw,
            )
        )
        return True


# ── Response-line correlation (issue #914) ───────────────────────────

#: Response lines whose question was not in the same batch are resolved
#: with one small query each. The split can only happen at a batch
#: boundary, so the realistic count is 0 or 1; the cap is a backstop
#: against a malformed or replayed batch turning one POST into a
#: thousand round trips.
_MAX_DEFERRED_RESPONSES = 50

#: How far back to look for the question a late response answers. named
#: writes the two lines microseconds apart, so this only has to cover the
#: shipper's own batching interval; anything older is a different query
#: that happens to share the ephemeral port.
_RESPONSE_MATCH_WINDOW = timedelta(seconds=60)


def _correlation_key(
    parsed: Any,
) -> tuple[str | None, int | None, str | None, str | None]:
    """The tuple that ties a response line back to its question.

    The ephemeral source port does nearly all the work — it is unique per
    outstanding query from a given client — with qname and qtype as
    corroboration so a port reused inside the batch cannot cross-stamp.
    """
    return (parsed.client_ip, parsed.client_port, parsed.qname, parsed.qtype)


async def _stamp_deferred_responses(
    db: AsyncSession,
    server_id: uuid.UUID,
    deferred: list[Any],
) -> int:
    """Stamp responses whose query row was committed by an earlier batch.

    Returns how many were matched. An unmatched response is dropped
    rather than stored on its own: a row with an outcome and no question
    answers nothing, and inventing a query row for it would double-count
    every query in the analytics rollups.
    """
    if not deferred:
        return 0
    matched = 0
    for resp in deferred[:_MAX_DEFERRED_RESPONSES]:
        stmt = (
            select(DNSQueryLogEntry)
            .where(DNSQueryLogEntry.server_id == server_id)
            .where(DNSQueryLogEntry.rcode.is_(None))
            .where(DNSQueryLogEntry.qname == resp.qname)
            .where(DNSQueryLogEntry.qtype == resp.qtype)
            .where(DNSQueryLogEntry.client_port == resp.client_port)
            .where(DNSQueryLogEntry.ts >= resp.ts - _RESPONSE_MATCH_WINDOW)
            # A response cannot precede its question, but the two lines
            # carry independently-formatted timestamps, so allow a small
            # amount of slack rather than losing a match to rounding.
            .where(DNSQueryLogEntry.ts <= resp.ts + timedelta(seconds=1))
            .order_by(DNSQueryLogEntry.ts.desc(), DNSQueryLogEntry.id.desc())
            .limit(1)
        )
        if resp.client_ip is not None:
            stmt = stmt.where(DNSQueryLogEntry.client_ip == resp.client_ip)
        row = (await db.execute(stmt)).scalars().first()
        if row is None:
            continue
        row.rcode = resp.rcode
        row.answer_count = resp.answer_count
        if resp.rcode in ALWAYS_KEPT_RCODES:
            row.sample_weight = 1
        matched += 1
    return matched


# ── Admin runtime-state push (rendered config + rndc status) ─────────


class RenderedConfigFile(BaseModel):
    """One materialised file from the agent's rendered config tree."""

    path: str  # relative path inside the rendered/ dir, e.g. "named.conf" or "zones/example.com.db"
    content: str


class RenderedConfigReport(BaseModel):
    """Snapshot the agent ships after a successful structural apply.

    The agent walks ``state_dir/rendered/`` and ships every file it
    finds. Total payload is bounded by the size of the operator's
    config — typically <100 KB even for groups with hundreds of zones.
    """

    files: list[RenderedConfigFile]


# Hard cap on what the control plane will accept. Defends against an
# agent shipping an unbounded zone tree without the operator noticing.
_RENDERED_FILES_MAX = 5_000
_RENDERED_FILE_SIZE_MAX = 256 * 1024  # 256 KB per file
_RENDERED_TOTAL_SIZE_MAX = 8 * 1024 * 1024  # 8 MB total


@router.post("/admin/rendered-config")
async def agent_rendered_config(
    body: RenderedConfigReport,
    db: DB,
    auth: tuple[DNSServer, dict[str, Any]] = Depends(_auth_agent),
) -> dict[str, Any]:
    """Ingest the agent's most-recent rendered config snapshot.

    Idempotent: writes (or upserts) the single ``DNSServerRuntimeState``
    row keyed on server_id. The previous snapshot is replaced wholesale
    — there is no history kept beyond "current".
    """
    server, _ = auth
    files = body.files[:_RENDERED_FILES_MAX]
    total = 0
    sanitised: list[dict[str, str]] = []
    skipped_binary: list[str] = []
    for f in files:
        # PostgreSQL JSONB cannot store NUL (\u0000), and one such file would
        # refuse the whole snapshot (#2842). A NUL means binary, not config
        # (BIND's journals and signed-zone files): drop it, keep the rest.
        if "\x00" in f.content or "\x00" in f.path:
            skipped_binary.append(f.path.replace("\x00", ""))
            continue
        if len(f.content) > _RENDERED_FILE_SIZE_MAX:
            # Truncate rather than reject — operator wants to *see*
            # something even if a single file blew the cap.
            content = f.content[:_RENDERED_FILE_SIZE_MAX] + "\n... [truncated by control plane]\n"
        else:
            content = f.content
        total += len(content)
        if total > _RENDERED_TOTAL_SIZE_MAX:
            break
        sanitised.append({"path": f.path, "content": content})

    if skipped_binary:
        logger.warning(
            "rendered_config_skipped_binary",
            server_id=str(server.id),
            paths=skipped_binary[:50],
            count=len(skipped_binary),
        )

    now = datetime.now(UTC)
    state = await db.get(DNSServerRuntimeState, server.id)
    if state is None:
        state = DNSServerRuntimeState(
            server_id=server.id,
            rendered_files=sanitised,
            rendered_at=now,
        )
        db.add(state)
    else:
        state.rendered_files = sanitised
        state.rendered_at = now
    await db.commit()
    return {"status": "ok", "files": len(sanitised)}


class RndcStatusReport(BaseModel):
    text: str


@router.post("/admin/rndc-status")
async def agent_rndc_status(
    body: RndcStatusReport,
    db: DB,
    auth: tuple[DNSServer, dict[str, Any]] = Depends(_auth_agent),
) -> dict[str, str]:
    """Ingest the agent's most-recent ``rndc status`` output.

    The agent shells out to ``rndc status`` once a minute. We keep the
    raw text plus a timestamp; the UI shows it on the Overview tab so
    operators can confirm ``named`` is up + which zones are loaded
    without SSHing into the host.
    """
    server, _ = auth
    text = body.text[:_RENDERED_FILE_SIZE_MAX]  # rndc status is normally a few KB
    now = datetime.now(UTC)
    state = await db.get(DNSServerRuntimeState, server.id)
    if state is None:
        state = DNSServerRuntimeState(
            server_id=server.id,
            rndc_status_text=text,
            rndc_observed_at=now,
        )
        db.add(state)
    else:
        state.rndc_status_text = text
        state.rndc_observed_at = now
    await db.commit()
    return {"status": "ok"}
