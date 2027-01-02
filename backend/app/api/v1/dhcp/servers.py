"""DHCP server CRUD + sync/approve/leases."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any, Literal

import structlog
from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import func, or_, select

from app.api.deps import DB, CurrentUser, SuperAdmin
from app.api.pagination import DEFAULT_PAGE_SIZE, MAX_PAGE, MAX_PAGE_SIZE, Page, paginate
from app.api.v1._common import (
    WinRMSettings,
    readable_credentials,
    stored_credentials_or_422,
    unreadable_credentials,
    winrm_settings_from_blob,
)
from app.api.v1.dhcp._audit import write_audit
from app.api.v1.dhcp._leases import LeaseResponse, apply_lease_filters, enrich_leases
from app.core.agent_wake import (
    appliance_channel,
    collect_wake,
    dhcp_group_channel,
    dhcp_server_channel,
    dhcp_wake_channels,
    publish_wake,
)
from app.core.crypto import encrypt_dict
from app.core.permissions import require_resource_permission
from app.core.ssrf import assert_safe_target
from app.core.stored_secret_guard import (
    VERIFY_TLS_DEFAULTS,
    WINRM_TLS_DEFAULTS,
    checked_credential_block,
    require_secret_for_changed_connection,
    require_secret_for_new_winrm_port,
    require_secret_for_weaker_tls,
    require_secret_with_destination_change,
    sent_server_credential,
    winrm_port,
)
from app.core.update_nulls import audit_diff, snapshot
from app.drivers._winrm import validate_transport, winrm_settings_diff
from app.drivers.dhcp import enforces_mac_blocks, is_agentless, is_cloud, is_read_only
from app.drivers.dhcp.base import MACBlockDef, MACSyncError
from app.drivers.dhcp.fortigate import test_fortigate_credentials
from app.drivers.dhcp.registry import _DRIVERS as _DHCP_DRIVERS
from app.drivers.dhcp.registry import CLOUD_DHCP_DRIVERS, get_driver
from app.drivers.dhcp.windows import test_winrm_credentials
from app.models.audit import AuditLog
from app.models.dhcp import (
    DHCPClientClass,
    DHCPConfigOp,
    DHCPLease,
    DHCPMACBlock,
    DHCPScope,
    DHCPServer,
)
from app.models.ipam import Subnet
from app.models.metrics import DHCPMetricSample
from app.services import service_loss
from app.services.agents.container_oom import daemon_reported_by
from app.services.agents.daemon_state import is_not_serving
from app.services.agents.instance_ownership import duplicate_active as duplicate_agent_active
from app.services.agents.memory_status import (
    MAX_HISTORY_HOURS,
    MemoryHistory,
    MemoryStatus,
    fresh_memory_status,
    memory_history,
)
from app.services.agents.metric_samples import counted_minute
from app.services.agents.spool_status import SpoolStatus
from app.services.agents.version_skew import VersionSkew, dhcp_server_skew
from app.services.api_token_scopes import token_outbound
from app.services.appliance.ownership import owning_appliance_for_dhcp_server
from app.services.audit_chain import lock_audit_chain
from app.services.dhcp import discover_rates
from app.services.dhcp.cloud_writethrough import push_cloud_scope_upsert
from app.services.dhcp.config_bundle import build_config_bundle
from app.services.dhcp.deny_filter import (
    deny_state,
    other_entries_warning,
    try_lock_deny_sync,
)
from app.services.dhcp.mac_block_support import has_active_mac_blocks, not_enforced_text
from app.services.dhcp.option_spelling import (
    group_drivers,
    scopes_losing_raw_options,
    spelling_for_drivers,
)
from app.services.dhcp.option_validation import RAW_CODES_NONE, RAW_CODES_WINDOWS
from app.services.dhcp.pull_leases import pull_leases_from_server
from app.services.dhcp.server_removal import groups_left, mark_removing, start_removals
from app.services.dhcp.stats import (
    STATS_BUCKET_SECONDS,
    STATS_WINDOW_SECONDS,
    active_lease_count,
)
from app.services.ipam.utilization import recount_subnets_and_blocks

router = APIRouter(
    prefix="/servers",
    tags=["dhcp"],
    dependencies=[Depends(require_resource_permission("dhcp_server"))],
)

# Sourced from the registry so new drivers (e.g. windows_dhcp) are
# accepted automatically without having to touch this allowlist.
VALID_DRIVERS = frozenset(_DHCP_DRIVERS.keys())

logger = structlog.get_logger(__name__)


class WindowsCredentialsInput(BaseModel):
    """Windows DHCP admin credentials (for driver='windows_dhcp').

    Stored Fernet-encrypted on ``DHCPServer.credentials_encrypted``.
    The username and password are never returned — responses expose
    ``has_credentials`` and the non-secret ``winrm_settings`` (port,
    transport, TLS, certificate validation) only.

    All fields are optional to support **partial updates** on edit: if the
    server already has stored credentials, sending just ``{"transport":
    "credssp"}`` (for example) decrypts the existing blob, merges the
    transport change, and re-encrypts. On create, ``username`` + ``password``
    are still required — the create endpoint validates that explicitly.
    """

    username: str | None = None
    password: str | None = None
    winrm_port: int | None = None
    # transport: ntlm | credssp | basic (kerberos: #1128)
    transport: str | None = None
    use_tls: bool | None = None
    verify_tls: bool | None = None

    @field_validator("transport")
    @classmethod
    def _valid_transport(cls, v: str | None) -> str | None:
        # #426 / #1128: reject a transport this build cannot speak at save,
        # instead of failing opaquely at the first call.
        return validate_transport(v)

    @field_validator("winrm_port")
    @classmethod
    def _valid_port(cls, v: int | None) -> int | None:
        if v is not None and not 1 <= v <= 65535:
            raise ValueError("winrm_port must be between 1 and 65535")
        return v


class FortiGateCredentialsInput(BaseModel):
    """FortiGate API-token credentials (for driver='fortigate').

    Stored Fernet-encrypted on ``DHCPServer.credentials_encrypted`` as
    ``{api_token, vdom, verify_tls, ca_bundle_pem}``. The token is never returned; the
    response echoes only ``has_credentials`` + the non-secret ``vdom``.

    All fields optional to support partial edits (change ``vdom`` /
    ``verify_tls`` without re-typing the token — the create endpoint still
    requires ``api_token`` on first set).
    """

    api_token: str | None = None
    vdom: str | None = None
    verify_tls: bool | None = None
    # Without the field a bundle sent to the test endpoint is dropped unread.
    ca_bundle_pem: str | None = None


class ServerCreate(BaseModel):
    name: str
    description: str = ""
    driver: str = "kea"
    host: str
    # None → resolved per-driver in the handler (443 for cloud/REST drivers like
    # FortiGate that dial HTTPS, 67 for agent/agentless DHCP daemons). A literal
    # 67 default would silently point a FortiGate at ``https://host:67`` (#630).
    port: int | None = None
    roles: list[str] = []
    server_group_id: uuid.UUID | None = None
    # Kea HA listener URL (this server's own endpoint). Empty string
    # = standalone / no HA. Only meaningful for Kea servers in a
    # group with another Kea peer.
    ha_peer_url: str = ""
    # Only used when driver='windows_dhcp' — ignored otherwise.
    windows_credentials: WindowsCredentialsInput | None = None
    # Provider credential dict for agentless cloud/REST drivers
    # (driver='fortigate' → {api_token, vdom, verify_tls}). Ignored for
    # other drivers.
    cloud_credentials: dict[str, Any] | None = None

    @field_validator("driver")
    @classmethod
    def _d(cls, v: str) -> str:
        if v not in VALID_DRIVERS:
            raise ValueError(f"driver must be one of {sorted(VALID_DRIVERS)}")
        return v


class ServerUpdate(BaseModel):
    name: str | None = None
    description: str | None = None
    driver: str | None = None
    host: str | None = None
    port: int | None = None
    roles: list[str] | None = None
    server_group_id: uuid.UUID | None = None
    # #7379 — accept that the change leaves a server group with active scopes
    # without a working Kea server; without it such a change is a 409.
    acknowledge_service_loss: bool = False
    ha_peer_url: str | None = None
    status: str | None = None
    # Pass a full ``WindowsCredentialsInput`` to replace creds; ``null``
    # (the default) leaves them untouched. To clear, set an empty dict
    # ``{}`` — server treats it as "remove credentials".
    windows_credentials: WindowsCredentialsInput | dict[str, Any] | None = None
    # Agentless cloud/REST creds (fortigate). Same contract: ``null`` =
    # leave, ``{}`` = clear, dict = decrypt-merge-reencrypt (so vdom /
    # verify_tls can change without re-typing the token).
    cloud_credentials: dict[str, Any] | None = None

    @field_validator("windows_credentials")
    @classmethod
    def _well_formed_block(cls, v: Any) -> Any:
        return checked_credential_block(WindowsCredentialsInput, v)

    @field_validator("driver")
    @classmethod
    def _d(cls, v: str | None) -> str | None:
        if v is not None and v not in VALID_DRIVERS:
            raise ValueError(f"driver must be one of {sorted(VALID_DRIVERS)}")
        return v


# #1238 — shared by ``ServerResponse`` and the group roll-up's
# ``ServerSummary`` so the two descriptions of one column cannot drift.
HA_STATE_DESCRIPTION = (
    "Kea HA state reported by the DHCPv4 daemon. Null when the server takes part "
    "in no HA relationship (a standalone group, no partner or peer URL, or "
    "sidelined): it is cleared once the server's config carries no HA hook "
    "(#3241). HA covers DHCPv4 only: DHCPv6 scopes on the group are served by "
    "each member independently (#1238)."
)


def _duplicate_agent_fields(s: DHCPServer) -> dict[str, Any]:
    """#3143 — the server row's duplicate-agent fields, all empty unless an
    episode is current (one reading, shared with the alert)."""
    if not duplicate_agent_active(s):
        return {}
    return {
        "duplicate_agent": True,
        "duplicate_agent_since": s.duplicate_agent_first_at,
        "duplicate_agent_last_at": s.duplicate_agent_last_at,
        "duplicate_agent_ip": s.duplicate_agent_ip,
    }


class ServerResponse(BaseModel):
    id: uuid.UUID
    name: str
    description: str
    driver: str
    host: str
    port: int
    roles: list[str]
    server_group_id: uuid.UUID | None
    status: str
    last_sync_at: datetime | None
    last_sync_error: str | None = None
    last_sync_error_at: datetime | None = None
    last_health_check_at: datetime | None
    agent_registered: bool
    agent_approved: bool
    agent_last_seen: datetime | None
    last_seen_ip: str | None
    agent_version: str | None
    # #5941 — derived, never stored: ``agent_version`` against the control
    # plane's release. ``unknown`` for a dev / nightly / unreported version,
    # ``not_applicable`` for a driver that has no agent.
    version_skew: VersionSkew
    config_etag: str | None
    config_pushed_at: datetime | None
    has_credentials: bool
    is_agentless: bool
    enforces_mac_blocks: bool = Field(
        description=(
            "False when the group's MAC blocks are never sent to this server (FortiGate): "
            "a blocked device can still get a lease from it."
        ),
    )
    # The name predates per-object writes (#6201). Kept, with its value, for
    # the clients that read it.
    is_read_only: bool = Field(
        description=(
            "True when the server takes no whole-configuration push (`/sync` refuses it). "
            "It does NOT mean SpatiumDDI leaves the server unchanged: for `windows_dhcp`, "
            "saving or deleting a scope, pool or reservation writes to the server at once."
        ),
    )
    # Non-secret FortiGate VDOM, echoed back from the decrypted credential
    # dict for cloud drivers so the edit modal can show / change it without
    # re-entering the token. Null for non-cloud drivers.
    vdom: str | None = None
    # Non-secret TLS-verify flag, echoed for cloud drivers so the edit modal
    # can seed the checkbox from the stored value instead of resetting it to a
    # hard-coded default (which would silently re-disable verification on any
    # unrelated edit). Null for non-cloud drivers.
    verify_tls: bool | None = None
    # The stored non-secret WinRM settings (windows_dhcp with credentials;
    # null otherwise). Lets the edit dialog show what is stored, so an
    # untouched save sends nothing and keeps it. Never carries the secrets.
    winrm_settings: WinRMSettings | None = None
    # Kea HA listener URL this server exposes to its partner.
    ha_peer_url: str = ""
    # Kea HA state — latest value reported by the agent's periodic
    # ``status-get`` poll. Null for standalone servers (group size < 2).
    ha_state: str | None = Field(default=None, description=HA_STATE_DESCRIPTION)
    ha_last_heartbeat_at: datetime | None = None
    # Per-server maintenance mode (issue #182).
    maintenance_mode: bool = False
    maintenance_started_at: datetime | None = None
    # #882 — last config-apply verdict reported by the agent.
    # ``ok`` / ``reverted`` / ``revert_failed`` / ``no_previous``; NULL when
    # the agent has never reported (a pre-#882 agent, or an agentless driver
    # with no apply loop). NULL means UNKNOWN, never "fine".
    config_apply_status: str | None = None
    config_apply_error: str | None = None
    config_failed_etag: str | None = None
    config_apply_at: datetime | None = None
    # #1077 — the agent's push spool as last reported on its heartbeat.
    # NULL when never reported (a pre-#1077 agent, or an agentless driver):
    # UNKNOWN, never "empty".
    spool_status: SpoolStatus | None = None
    # #4193 — the agent's actual memory use as last reported on its heartbeat
    # (container used / peak / limit, daemon and agent RSS). NULL when never
    # reported (an older agent, an agentless driver): UNKNOWN, never 0.
    memory_status: MemoryStatus | None = None
    # #1067 — the daemon state the agent reports on its heartbeat. ``ok`` or
    # ``degraded`` (the agent's own word); NULL when the agent has never
    # reported one — UNKNOWN, never "fine". ``daemon_status_since`` is when
    # the CURRENT state began; a repeated report never moves it.
    daemon_status: str | None = None
    daemon_reason: str | None = None
    daemon_status_since: datetime | None = None
    # #5704 — the agent's DISCOVER watch: running | off | failed; NULL = never
    # reported (older agent, or an agentless driver that cannot watch).
    discover_watch_state: str | None = None
    # Derived, never stored: ``daemon_state.is_not_serving``, the one reading
    # of the three fields above that the ``agent_daemon_degraded`` rule, the
    # server chip, the detail banner and the dashboard all share. ``true`` —
    # the agent reports a daemon that is not serving. ``false`` — ``ok``, or
    # a ``degraded`` that is the agent echoing a failed config apply, which
    # ``config_apply_status`` reports at #882's severity. ``null`` — never
    # reported.
    daemon_not_serving: bool | None = None
    # #2962 — who the current not-``ok`` daemon state came from: ``agent``
    # (its own heartbeat) or ``supervisor`` (the appliance's supervisor, from
    # the kubelet's container state, when the agent died with its container
    # or has gone silent). ``null`` on ``ok`` or never reported. Derived
    # (``container_oom.daemon_reported_by``), the same reading the alert's
    # wording uses.
    daemon_reported_by: Literal["agent", "supervisor"] | None = None
    # #3143 — a second live agent process is polling as this server (a cloned
    # VM or a copied state dir keeps the agent_id) and is being refused: only
    # the most recent process is served. Derived
    # (``instance_ownership.duplicate_active``), as the
    # ``dhcp_agent_duplicate_instance`` alert reads it. ``duplicate_agent_ip``
    # is where the refused process last polled from.
    duplicate_agent: bool = False
    duplicate_agent_since: datetime | None = None
    duplicate_agent_last_at: datetime | None = None
    duplicate_agent_ip: str | None = None
    maintenance_reason: str | None = None
    # #6977 — a delete was asked for and a worker is taking the server's leases and
    # log lines out. It is in no group any more and its agent is refused.
    # ``removing_group_id`` is the group it was in.
    removing: bool = False
    removing_group_id: uuid.UUID | None = None
    created_at: datetime
    modified_at: datetime

    model_config = {"from_attributes": True}

    @classmethod
    def from_model(cls, s: DHCPServer) -> ServerResponse:
        agentless = is_agentless(s.driver)
        # Echo the non-secret VDOM for cloud drivers (best-effort decrypt —
        # never surface the token, and never fail the response on a bad blob).
        vdom: str | None = None
        verify_tls: bool | None = None
        if is_cloud(s.driver) and s.credentials_encrypted:
            try:
                from app.core.crypto import decrypt_dict  # noqa: PLC0415

                _creds = decrypt_dict(s.credentials_encrypted)
                vdom = _creds.get("vdom")
                # Default the echo to True to match the secure create default
                # for rows stored before this field existed.
                verify_tls = bool(_creds.get("verify_tls", True))
            except Exception:  # noqa: BLE001 — never break the listing
                vdom = None
                verify_tls = None
        return cls(
            id=s.id,
            # The row's own name is a stand-in while it is being removed.
            name=s.removing_name or s.name,
            removing=s.removing_at is not None,
            removing_group_id=s.removing_group_id,
            description=s.description,
            driver=s.driver,
            host=s.host,
            port=s.port,
            roles=list(s.roles or []),
            server_group_id=s.server_group_id,
            status=s.status,
            last_sync_at=s.last_sync_at,
            last_sync_error=s.last_sync_error,
            last_sync_error_at=s.last_sync_error_at,
            last_health_check_at=s.last_health_check_at,
            agent_registered=s.agent_registered,
            # Agentless drivers have no agent to approve, so "approval" is
            # a no-op concept for them. Return True unconditionally so the
            # UI doesn't display a bogus "pending approval" affordance on
            # windows_dhcp rows (including rows created before the
            # create-path auto-approve landed).
            agent_approved=True if agentless else s.agent_approved,
            agent_last_seen=s.agent_last_seen,
            last_seen_ip=s.last_seen_ip,
            agent_version=s.agent_version,
            version_skew=dhcp_server_skew(s.driver, s.agent_version),
            config_etag=s.config_etag,
            config_pushed_at=s.config_pushed_at,
            has_credentials=bool(s.credentials_encrypted),
            is_agentless=agentless,
            enforces_mac_blocks=enforces_mac_blocks(s.driver),
            is_read_only=is_read_only(s.driver),
            vdom=vdom,
            verify_tls=verify_tls,
            winrm_settings=(
                winrm_settings_from_blob(s.credentials_encrypted)
                if s.driver == "windows_dhcp"
                else None
            ),
            ha_peer_url=s.ha_peer_url or "",
            ha_state=s.ha_state,
            ha_last_heartbeat_at=s.ha_last_heartbeat_at,
            maintenance_mode=s.maintenance_mode,
            maintenance_started_at=s.maintenance_started_at,
            maintenance_reason=s.maintenance_reason,
            config_apply_status=s.config_apply_status,
            config_apply_error=s.config_apply_error,
            config_failed_etag=s.config_failed_etag,
            config_apply_at=s.config_apply_at,
            spool_status=s.spool_status,
            memory_status=fresh_memory_status(s.memory_status),
            daemon_status=s.daemon_status,
            daemon_reason=s.daemon_reason,
            daemon_status_since=s.daemon_status_since,
            discover_watch_state=s.discover_watch_state,
            daemon_not_serving=is_not_serving(s.daemon_status, s.daemon_reason),
            daemon_reported_by=daemon_reported_by(s.daemon_status, s.daemon_reason),
            **_duplicate_agent_fields(s),
            created_at=s.created_at,
            modified_at=s.modified_at,
        )


class ServerSyncResponse(BaseModel):
    """Result of ``POST /servers/{id}/sync``.

    Two shapes behind one route, which is why it needs its own model rather
    than the shared ``StatusResponse``: an agentless cloud driver reconciles
    scopes inline and reports how many; an agent-based one queues a config op
    and reports the op id + the bundle etag the agent will converge on.
    Whichever branch ran, the fields belonging to the other are ``null``.
    """

    status: str
    #: Cloud/agentless branch — scopes pushed in this reconcile.
    #:
    #: **Wire change (#917):** this was previously emitted as a JSON *string*
    #: (``"3"``) because the untyped handler returned ``dict[str, str]``.
    #: Typing the route corrected it to a number. Called out rather than
    #: slipped in: a change in a PR about client contracts is exactly the
    #: kind that should not be silent. No shipped caller reads it — the UI
    #: shows the audit row, not this field.
    scopes: int | None = None
    #: Agent branch — the queued ``dhcp_config_op`` and the bundle etag.
    op_id: uuid.UUID | None = None
    etag: str | None = None


class TestWindowsCredentialsRequest(BaseModel):
    """Pre-save dry-run: test a host + creds without writing them to the DB.

    For editing an existing server, omit ``credentials`` and pass the
    ``server_id`` — the endpoint decrypts the stored credentials and runs
    the same probe. If both are omitted, the request is rejected.
    """

    host: str
    credentials: WindowsCredentialsInput | None = None
    server_id: uuid.UUID | None = None


class TestResult(BaseModel):
    ok: bool
    message: str


class TestFortiGateCredentialsRequest(BaseModel):
    """Pre-save / post-save dry-run probe for a FortiGate DHCP server.

    * **Pre-save** — pass ``host`` + ``port`` + ``credentials`` (typed in
      the create/edit form). Nothing is written to the DB.
    * **Post-save** — pass ``server_id`` only; stored Fernet-encrypted
      credentials are decrypted and used. A partial ``credentials`` dict
      (e.g. a new ``vdom`` without the token) is merged with the stored
      blob when ``server_id`` is also supplied. With a token, ``server_id``
      supplies only the stored CA bundle, when the request carries none.
    """

    host: str | None = None
    port: int = 443
    credentials: FortiGateCredentialsInput | None = None
    server_id: uuid.UUID | None = None


class FortiGateExistingDHCPServer(BaseModel):
    """A DHCP-server object already present on a FortiGate interface — the
    preflight surfaces its counts so a destructive sync/adopt is visible."""

    mkey: int | None = None
    ip_range_count: int = 0
    reserved_count: int = 0
    option_count: int = 0
    # True when this object is one SpatiumDDI already owns (its mkey is
    # recorded in some scope's provider_refs), so adopting it is a no-op —
    # False means a plain sync would clobber operator-managed config.
    managed: bool = False


class FortiGateInterface(BaseModel):
    name: str
    cidr: str
    ip: str
    netmask: str
    status: str = ""
    alias: str = ""
    # Which managed scope (if any) this interface's CIDR matches.
    matched_subnet_id: uuid.UUID | None = None
    matched_scope_id: uuid.UUID | None = None
    # A pre-existing DHCP server on this interface, or null if none.
    existing_dhcp_server: FortiGateExistingDHCPServer | None = None


class SyncLeasesResponse(BaseModel):
    server_leases: int
    imported: int
    refreshed: int
    removed: int = 0
    ipam_created: int
    ipam_refreshed: int
    ipam_revoked: int = 0
    out_of_scope: int
    scopes_imported: int = 0
    scopes_refreshed: int = 0
    scopes_skipped_no_subnet: int = 0
    pools_synced: int = 0
    statics_synced: int = 0
    pools_removed: int = 0
    statics_removed: int = 0
    # #6025 — addresses of gone or moved reservations kept because a DNS alias
    # or a device record hangs off them.
    addresses_kept: list[str] = []
    # #1110 — scopes this server holds whose import belongs to another member
    # of its group (one member imports a shared scope; the rest report).
    scopes_deferred: int = 0
    # MAC deny-filter reconciliation against the group's active blocks.
    # Zero when the server isn't in a group or has no blocks configured.
    mac_blocks_added: int = 0
    mac_blocks_removed: int = 0
    errors: list[str]
    # #1110 — standing conditions rather than failures of this sync: a scope
    # two Windows members serve uncoordinated, failover partners whose
    # configuration has drifted, a failover read that was denied.
    warnings: list[str] = []
    # Set on the agent-based no-op path (Kea): a human-readable explanation
    # that there was nothing to pull and the agent was nudged to re-poll its
    # config. ``None`` for the normal agentless lease-pull path.
    note: str | None = None


# #1110 — Kea serves every scope of its group through the bundle, and Windows
# serves the scopes the write-through puts on it. The two have no protocol in
# common: Kea's HA hook and Windows failover cannot coordinate, so a group
# with both kinds of member hands every Windows-held scope out twice. Refused
# at the two places a server joins a group from the API; an existing mixed
# group is surfaced on the group's Windows failover view instead.
_UNCOORDINATABLE_DRIVERS = frozenset({"kea", "windows_dhcp"})


async def _assert_group_options_servable(
    db: DB, group_id: uuid.UUID | None, driver: str, *, exclude_server_id: uuid.UUID | None = None
) -> None:
    """422 when this server joining ``group_id`` would make its servers drop
    raw-code options already stored on the group's scopes (#1347).

    Windows reads ``opt-NN`` and drops ``code:NN``; Kea and FortiGate the
    reverse. The scope write refuses a key the group cannot serve, but a
    scope saved on a Kea, FortiGate or empty group kept its ``code:NN`` when
    a Windows server joined, and was then served without it, silently.
    """
    if group_id is None:
        return
    drivers = await group_drivers(db, group_id, exclude_server_id=exclude_server_id)
    affected = await scopes_losing_raw_options(db, group_id, drivers | {driver})
    if not affected:
        return
    # #7398 — a re-key before the server is in is refused (the group still
    # reads the other spelling), so the advice is remove, add, set again.
    spelling = spelling_for_drivers(drivers | {driver})
    if spelling == RAW_CODES_NONE:
        advice = (
            "No raw spelling reaches every server of such a group: note the values and "
            "remove those options, or use a named option."
        )
    else:
        again = "opt-NN" if spelling == RAW_CODES_WINDOWS else "code:NN"
        advice = (
            "Note the values and remove those options, add the server, then set them "
            f"again as {again} (a named option can also be used, where there is one)."
        )
    listed = "; ".join(f"{label}: {', '.join(keys)}" for label, keys in affected[:5])
    more = f" (and {len(affected) - 5} more)" if len(affected) > 5 else ""
    raise HTTPException(
        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        detail=(
            f"A {driver} server in this group would not serve raw options already set "
            f"on {len(affected)} scope(s): {listed}{more}. Windows reads opt-NN and drops "
            f"code:NN, Kea and FortiGate the reverse. {advice}"
        ),
    )


async def _assert_no_v6_scopes_for_windows(db: DB, group_id: uuid.UUID | None, driver: str) -> None:
    """422 when a Windows server would join a group with DHCPv6 scopes (#1480).

    The Windows write path speaks DHCPv4 only, so it cannot serve them."""
    if group_id is None or driver != "windows_dhcp":
        return
    names = (
        (
            await db.execute(
                select(DHCPScope.name)
                .where(
                    DHCPScope.group_id == group_id,
                    DHCPScope.address_family == "ipv6",
                    DHCPScope.deleted_at.is_(None),
                )
                .limit(5)
            )
        )
        .scalars()
        .all()
    )
    if names:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=(
                "This group has DHCPv6 scopes, and SpatiumDDI manages Windows DHCP over "
                f"DHCPv4 only, so a Windows server could not serve them "
                f"({', '.join(n or '(unnamed)' for n in names)}). Use a group without "
                "DHCPv6 scopes."
            ),
        )


async def _assert_no_relay_classes_for_non_kea(
    db: DB, group_id: uuid.UUID | None, driver: str
) -> None:
    """422 when a non-Kea server would join a group holding option 82 classes (#54).

    The class API refuses an option 82 ``match_spec`` in a group whose servers
    are all non-Kea; this is the other direction, a Windows or FortiGate server
    joining (or an existing server being moved into, or re-driven in) a group
    that already holds one, which would leave a class nothing renders."""
    if group_id is None or driver == "kea":
        return
    names = (
        (
            await db.execute(
                select(DHCPClientClass.name)
                .where(
                    DHCPClientClass.group_id == group_id,
                    DHCPClientClass.match_spec.is_not(None),
                )
                .limit(5)
            )
        )
        .scalars()
        .all()
    )
    if names:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=(
                "This group has client classes built from an option 82 match "
                f"({', '.join(names)}), which only Kea renders, so a {driver} server could "
                "not apply them. Delete those classes or use another group."
            ),
        )


async def _assert_driver_mix_allowed(
    db: DB, group_id: uuid.UUID | None, driver: str, *, exclude_server_id: uuid.UUID | None = None
) -> None:
    if group_id is None or driver not in _UNCOORDINATABLE_DRIVERS:
        return
    other = "windows_dhcp" if driver == "kea" else "kea"
    q = select(DHCPServer.name).where(
        DHCPServer.server_group_id == group_id, DHCPServer.driver == other
    )
    if exclude_server_id is not None:
        q = q.where(DHCPServer.id != exclude_server_id)
    clash = (await db.execute(q.limit(3))).scalars().all()
    if clash:
        kinds = {"kea": "Kea", "windows_dhcp": "Windows DHCP"}
        raise HTTPException(
            status_code=422,
            detail=(
                f"This server group already has {kinds[other]} members "
                f"({', '.join(clash)}). Kea and Windows DHCP servers cannot coordinate — "
                f"Kea's HA and Windows failover do not speak to each other — so a group "
                f"with both would hand out every scope's addresses from two servers that "
                f"do not know about each other. Put the {kinds[driver]} server in its own "
                f"server group."
            ),
        )


@router.get("", response_model=list[ServerResponse])
async def list_servers(
    db: DB,
    _: CurrentUser,
    version_skew: list[VersionSkew] | None = Query(
        None,
        description=(
            "Keep only servers with one of these verdicts (repeatable). "
            "``behind`` + ``ahead`` is every agent on another release."
        ),
    ),
) -> list[ServerResponse]:
    res = await db.execute(select(DHCPServer).order_by(DHCPServer.name))
    rows = [ServerResponse.from_model(s) for s in res.scalars().all()]
    if version_skew:
        rows = [r for r in rows if r.version_skew in version_skew]
    return rows


async def _checked_server_name(db: DB, name: str) -> str:
    """A name typed for a server, trimmed: 422 when blank, 409 when taken.

    #6272: a space left at either end is never meant, and Kea cannot take one in
    a failover pair's peer names.
    """
    name = name.strip()
    if not name:
        raise HTTPException(status_code=422, detail="A DHCP server needs a name")
    existing = await db.execute(select(DHCPServer).where(DHCPServer.name == name))
    if existing.scalar_one_or_none():
        raise HTTPException(status_code=409, detail="A DHCP server with that name exists")
    return name


@router.post("", response_model=ServerResponse, status_code=status.HTTP_201_CREATED)
async def create_server(body: ServerCreate, db: DB, user: SuperAdmin) -> ServerResponse:
    body = body.model_copy(update={"name": await _checked_server_name(db, body.name)})

    await _assert_driver_mix_allowed(db, body.server_group_id, body.driver)
    await _assert_group_options_servable(db, body.server_group_id, body.driver)
    await _assert_no_v6_scopes_for_windows(db, body.server_group_id, body.driver)
    await _assert_no_relay_classes_for_non_kea(db, body.server_group_id, body.driver)
    payload = body.model_dump(exclude={"windows_credentials", "cloud_credentials"})
    # Resolve the per-driver default port when the caller omitted it: cloud/REST
    # drivers (FortiGate) speak HTTPS on 443; agent/agentless DHCP daemons use 67.
    if payload.get("port") is None:
        payload["port"] = 443 if body.driver in CLOUD_DHCP_DRIVERS else 67
    s = DHCPServer(**payload)
    if body.driver == "windows_dhcp" and body.windows_credentials is not None:
        creds = body.windows_credentials.model_dump(exclude_none=True)
        if not creds.get("username") or not creds.get("password"):
            raise HTTPException(
                status_code=400,
                detail="windows_dhcp create requires both username and password",
            )
        # Fill in sensible defaults for optional fields not set by the client.
        creds.setdefault("transport", "ntlm")
        creds.setdefault("use_tls", False)
        creds.setdefault("verify_tls", False)
        # #426: HTTPS WinRM listens on 5986, not 5985 — derive the port
        # default from the (now-resolved) use_tls flag.
        creds.setdefault("winrm_port", 5986 if creds.get("use_tls") else 5985)
        s.credentials_encrypted = encrypt_dict(creds)
    elif body.driver in CLOUD_DHCP_DRIVERS:
        cloud = dict(body.cloud_credentials or {})
        if not cloud.get("api_token"):
            raise HTTPException(
                status_code=400,
                detail=f"{body.driver} create requires an 'api_token' in cloud_credentials",
            )
        cloud.setdefault("vdom", "root")
        # Secure-by-default: the FortiOS admin Bearer token is sensitive, so
        # verify the TLS chain unless the operator explicitly opts out. Any
        # ``ca_bundle_pem`` the caller supplied flows through untouched.
        cloud.setdefault("verify_tls", True)
        s.credentials_encrypted = encrypt_dict(cloud)
    # Agentless drivers have no agent to approve; skip the pending-approval
    # dance entirely so the UI doesn't show a bogus "Approve" button.
    if is_agentless(body.driver):
        s.agent_approved = True
        # #5010 — nothing has probed this server yet; "active" (the column
        # default) would claim a health nobody checked. The first health
        # check, queued below, sets active or unreachable.
        s.status = "pending"
    db.add(s)
    await db.flush()

    audit_payload = body.model_dump(
        mode="json", exclude={"windows_credentials", "cloud_credentials"}
    )
    audit_payload["windows_credentials_set"] = bool(body.windows_credentials)
    audit_payload["cloud_credentials_set"] = bool(body.cloud_credentials)
    write_audit(
        db,
        user=user,
        action="create",
        resource_type="dhcp_server",
        resource_id=str(s.id),
        resource_display=s.name,
        new_value=audit_payload,
    )
    # #430 — a new member can flip a group from standalone to HA (≥2 Kea
    # members), re-rendering every peer's failover block. Wake the group so
    # survivors converge at ~0 s instead of the 12 s safety tick.
    if s.server_group_id is not None:
        collect_wake(dhcp_group_channel(s.server_group_id))
    await db.commit()
    await db.refresh(s)
    if s.status == "pending":
        _queue_first_health_check(s.id)
    return ServerResponse.from_model(s)


def _queue_first_health_check(server_id: uuid.UUID) -> None:
    """Probe a just-created agentless server now (#5010) rather than at the
    next sweep. Fire-and-forget: a broker outage must not fail the create —
    the periodic sweep picks the server up."""
    from app.tasks.dhcp_health import check_dhcp_server_health  # noqa: PLC0415

    try:
        check_dhcp_server_health.delay(str(server_id))
    except Exception:  # noqa: BLE001
        logger.warning("dhcp_first_health_check_not_queued", server_id=str(server_id))


# The FortiGate settings the edit dialog fills in, and sends, when the stored
# ones cannot be read.
_FORTIGATE_UNREADABLE_FORM: dict[str, Any] = {"vdom": "root", "verify_tls": True}


def _require_secret_for_blob_change(server: DHCPServer, body: Any) -> None:
    """422 when an edit keeps the stored WinRM password or FortiGate token but
    moves the WinRM port or checks the connection less strictly."""
    from app.core.crypto import decrypt_dict  # noqa: PLC0415

    windows = body.windows_credentials
    # Read the blob only for an edit that sends credential settings, so a blob
    # that cannot be decrypted never blocks a rename.
    if not server.credentials_encrypted or not (
        isinstance(windows, WindowsCredentialsInput) or body.cloud_credentials
    ):
        return
    try:
        stored = decrypt_dict(server.credentials_encrypted)
    except ValueError:
        return  # nothing readable is kept; the merge below asks for the whole set
    if isinstance(windows, WindowsCredentialsInput):
        require_secret_for_weaker_tls(
            stored,
            windows.model_dump(exclude_none=True),
            secret="password",
            defaults=WINRM_TLS_DEFAULTS,
        )
        require_secret_for_new_winrm_port(stored, windows.model_dump(exclude_none=True))
    if body.cloud_credentials:
        require_secret_for_weaker_tls(
            stored,
            body.cloud_credentials,
            secret="api_token",
            defaults=VERIFY_TLS_DEFAULTS,
        )


def _refuse_removing(server: DHCPServer) -> None:
    if server.removing_at is not None:
        raise HTTPException(
            status_code=409, detail=f"DHCP server {server.removing_name} is being removed"
        )


async def _server_to_change(db: DB, server_id: uuid.UUID) -> DHCPServer:
    """The server, for a request that changes it or talks to it. One that is being
    removed (#6977) is refused: an edit could put it back into a group."""
    server = await db.get(DHCPServer, server_id)
    if server is None:
        raise HTTPException(status_code=404, detail="Server not found")
    _refuse_removing(server)
    return server


@router.get("/{server_id}", response_model=ServerResponse)
async def get_server(server_id: uuid.UUID, db: DB, _: CurrentUser) -> ServerResponse:
    s = await db.get(DHCPServer, server_id)
    if s is None:
        raise HTTPException(status_code=404, detail="Server not found")
    return ServerResponse.from_model(s)


def _audit_kwargs(
    before: dict[str, Any], changes: dict[str, Any], audit_payload: dict[str, Any]
) -> dict[str, Any]:
    """``write_audit`` kwargs of a server update: old -> new of each changed
    field (#883), under the markers the handler already records (credential
    flags, WinRM diff, group moves)."""
    plain = {
        k: v
        for k, v in changes.items()
        if not k.startswith(("windows_credentials_", "cloud_credentials_"))
    }
    kwargs = audit_diff(before, plain)
    kwargs["changed_fields"] += [k for k in changes if k not in plain]
    kwargs["new_value"] = {**(kwargs["new_value"] or {}), **audit_payload} or None
    return kwargs


@router.put("/{server_id}", response_model=ServerResponse)
async def update_server(
    server_id: uuid.UUID, body: ServerUpdate, db: DB, user: SuperAdmin
) -> ServerResponse:
    s = await _server_to_change(db, server_id)

    old_group_id = s.server_group_id
    old_ha_peer_url = s.ha_peer_url

    changes = body.model_dump(
        exclude_none=True,
        exclude={"windows_credentials", "cloud_credentials", "acknowledge_service_loss"},
    )
    # #1458 — ``exclude_none`` treats an explicit ``null`` like an absent
    # key, so a server could be moved to another group but never taken out
    # of one. An ungrouped server is a valid state (the column is nullable
    # and create accepts it), so an explicitly sent ``server_group_id:
    # null`` clears the group. Every other field keeps "null = leave".
    clear_group = "server_group_id" in body.model_fields_set and body.server_group_id is None
    if clear_group:
        changes["server_group_id"] = None
    # #6272 — only a name that changes is checked, so an edit of another field
    # sends a stored name back as it is, whatever it holds.
    if body.name is not None and body.name != s.name:
        if body.name.strip() == s.name:
            del changes["name"]
        else:
            changes["name"] = await _checked_server_name(db, body.name)
    target_group = changes.get("server_group_id", s.server_group_id)
    target_driver = changes.get("driver", s.driver)
    if target_group != s.server_group_id or target_driver != s.driver:
        await _assert_driver_mix_allowed(db, target_group, target_driver, exclude_server_id=s.id)
        await _assert_group_options_servable(
            db, target_group, target_driver, exclude_server_id=s.id
        )
        await _assert_no_v6_scopes_for_windows(db, target_group, target_driver)
        await _assert_no_relay_classes_for_non_kea(db, target_group, target_driver)
    if target_group != s.server_group_id:
        # #2899 — a cluster node's Kea is behind the MetalLB relay VIP
        # Service; it cannot move into a ``direct`` group while a VIP is set.
        from app.services.dhcp.relay_vip import server_join_refusal  # noqa: PLC0415

        refusal = await server_join_refusal(db, s, target_group)
        if refusal is not None:
            raise HTTPException(status_code=422, detail=refusal)
    # The stored credential belongs to the driver it was entered for (a WinRM
    # login, a FortiGate token, nothing for Kea) and the dialog draws only the
    # chosen driver's fields, so a driver switch drops it instead of asking for
    # it on a move (#5136, #5137); the new driver's are entered as on create.
    driver_switched = target_driver != s.driver
    # A credential block of a driver the server does not have is ignored: it
    # must neither count as sending the stored credential again nor change the
    # stored blob's settings. ``{}`` (clear) is honoured for any driver.
    if target_driver != "windows_dhcp" and isinstance(
        body.windows_credentials, WindowsCredentialsInput
    ):
        body = body.model_copy(update={"windows_credentials": None})
    if target_driver not in CLOUD_DHCP_DRIVERS and body.cloud_credentials:
        body = body.model_copy(update={"cloud_credentials": None})
    require_secret_with_destination_change(
        s,
        {
            **changes,
            "credentials": sent_server_credential(body.windows_credentials, body.cloud_credentials),
        },
        destination=("host", "port"),
        secrets={"credentials": None if driver_switched else s.credentials_encrypted},
    )
    if not driver_switched:
        _require_secret_for_blob_change(s, body)
    if target_group != s.server_group_id:
        # A move queries after it changed the row, which writes the row before
        # the audit row is staged. Every other DHCP change has the audit-chain
        # lock before it asks for the server rows (#6717), so this one does too.
        await lock_audit_chain(db)
        # A delete marks the server under that lock: it did not get in between.
        await db.refresh(s, ["removing_at", "removing_name"])
        _refuse_removing(s)
        # #7379 — judged on the row as it still is, in the group it leaves.
        if not body.acknowledge_service_loss:
            if losses := await service_loss.dhcp_losses(db, [s]):
                raise service_loss.refusal(losses)
    before = snapshot(s, changes)
    for k, v in changes.items():
        setattr(s, k, v)

    # Wake the server's own long-poll on any update; if its group
    # membership or HA listener URL changed, also wake BOTH the old and
    # new group channels (a peer add/remove/move shifts the group bundle
    # for every member, not just this server).
    collect_wake(dhcp_server_channel(s.id))
    if s.server_group_id != old_group_id or s.ha_peer_url != old_ha_peer_url:
        for gid in (old_group_id, s.server_group_id):
            if gid is not None:
                collect_wake(dhcp_group_channel(gid))

    # #1749 — an appliance's own DHCP server moved: repoint the appliance so
    # the supervisor renders AGENT_GROUP, the network mode and the #1167 HA
    # listener for the group the agent now serves. Found by FK, else by the
    # Fleet hostname rule (agents register by hostname and never set
    # ``appliance_id``). Only when the pointer names the group being left —
    # an appliance deliberately assigned elsewhere is not ours to redirect —
    # and never on a clear: a NULL group idles the supervisor's DHCP role.
    appliance_repointed_id: uuid.UUID | None = None
    if s.server_group_id is not None and s.server_group_id != old_group_id:
        owner = await owning_appliance_for_dhcp_server(db, s)
        if owner is not None and owner.assigned_dhcp_group_id == old_group_id:
            owner.assigned_dhcp_group_id = s.server_group_id
            appliance_repointed_id = owner.id
            collect_wake(appliance_channel(owner.id))

    # #2963 - a server moved into a group is a membership change: the group's
    # appliance-hosted Kea members get an empty HA peer URL derived from the
    # node address (host-networked HA-mode groups only; never overwrites).
    if s.server_group_id is not None and s.server_group_id != old_group_id:
        from app.services.dhcp.ha_peer_autofill import (  # noqa: PLC0415
            autofill_group_ha_peer_urls,
        )

        await autofill_group_ha_peer_urls(db, s.server_group_id, via="server_update")

    # Credentials handling:
    #   * None → leave alone
    #   * {}   → clear
    #   * dict with any subset of fields → decrypt-merge-reencrypt (so the
    #     UI can change just the transport/port/tls without re-typing the
    #     password).
    credentials_dropped = driver_switched and bool(s.credentials_encrypted)
    if driver_switched:
        s.credentials_encrypted = None
    winrm_diff: dict[str, dict[str, Any]] = {}
    if body.windows_credentials is not None:
        if isinstance(body.windows_credentials, WindowsCredentialsInput):
            patch = body.windows_credentials.model_dump(exclude_none=True)
            if not patch:
                # Empty WindowsCredentialsInput — treat as no-op.
                pass
            elif (existing := readable_credentials(s.credentials_encrypted)) is not None:
                # Merge: a key the request does not carry keeps its stored
                # value, so an edit that omits the TLS settings never resets
                # them to the create defaults.
                before_creds = dict(existing)
                existing.update(patch)
                s.credentials_encrypted = encrypt_dict(existing)
                changes["windows_credentials_updated"] = sorted(patch.keys())
                winrm_diff = winrm_settings_diff(before_creds, existing)
            else:
                # Nothing stored, or nothing that can be read (#7296): what
                # was typed is the whole set.
                if not patch.get("username") or not patch.get("password"):
                    if s.credentials_encrypted:
                        raise unreadable_credentials("both the user name and the password")
                    raise HTTPException(
                        status_code=400,
                        detail=(
                            "First-time credentials require both username and "
                            "password (other fields are optional)."
                        ),
                    )
                patch.setdefault("transport", "ntlm")
                patch.setdefault("use_tls", False)
                patch.setdefault("verify_tls", False)
                # #426: TLS-aware port default (5986 for HTTPS WinRM).
                patch.setdefault("winrm_port", 5986 if patch.get("use_tls") else 5985)
                s.credentials_encrypted = encrypt_dict(patch)
                changes["windows_credentials_set"] = True
                winrm_diff = winrm_settings_diff(None, patch)
        elif body.windows_credentials == {}:
            s.credentials_encrypted = None
            changes["windows_credentials_cleared"] = True

    # Cloud/REST creds (fortigate): None → leave, {} → clear, dict → merge.
    if body.cloud_credentials is not None:
        if body.cloud_credentials == {}:
            s.credentials_encrypted = None
            changes["cloud_credentials_cleared"] = True
        else:
            patch = {k: v for k, v in body.cloud_credentials.items() if v is not None}
            existing = readable_credentials(s.credentials_encrypted)
            if existing is not None:
                existing.update(patch)
                s.credentials_encrypted = encrypt_dict(existing)
                changes["cloud_credentials_updated"] = sorted(patch.keys())
            elif patch.get("api_token"):
                patch.setdefault("vdom", "root")
                patch.setdefault("verify_tls", True)
                s.credentials_encrypted = encrypt_dict(patch)
                changes["cloud_credentials_set"] = True
            elif not s.credentials_encrypted:
                raise HTTPException(
                    status_code=400,
                    detail="First-time cloud credentials require an 'api_token'.",
                )
            elif any(_FORTIGATE_UNREADABLE_FORM.get(k) != v for k, v in patch.items()):
                raise unreadable_credentials("the API token")
            # Else: what the edit dialog sends with every save when it cannot
            # read the settings; the stored blob stays as it is (#7296).

    # The changed fields' old -> new come from audit_diff (#883); this holds
    # only the markers the handler adds on top of them.
    audit_payload: dict[str, Any] = {}
    # Audited only when it was said.
    if body.acknowledge_service_loss:
        audit_payload["acknowledge_service_loss"] = True
    if clear_group:
        audit_payload["server_group_id"] = None
    if "name" in changes:
        audit_payload["name"] = changes["name"]
    if appliance_repointed_id is not None:
        audit_payload["appliance_repointed_id"] = str(appliance_repointed_id)
    if "windows_credentials_set" in changes:
        audit_payload["windows_credentials_set"] = True
    if "windows_credentials_cleared" in changes:
        audit_payload["windows_credentials_cleared"] = True
    if "windows_credentials_updated" in changes:
        audit_payload["windows_credentials_updated"] = changes["windows_credentials_updated"]
    if winrm_diff:
        audit_payload["winrm_settings_changed"] = winrm_diff
    if "cloud_credentials_set" in changes:
        audit_payload["cloud_credentials_set"] = True
    if "cloud_credentials_updated" in changes:
        audit_payload["cloud_credentials_updated"] = changes["cloud_credentials_updated"]
    if "cloud_credentials_cleared" in changes:
        audit_payload["cloud_credentials_cleared"] = True
    if credentials_dropped:
        audit_payload["credentials_cleared_on_driver_switch"] = True

    write_audit(
        db,
        user=user,
        action="update",
        resource_type="dhcp_server",
        resource_id=str(s.id),
        resource_display=s.name,
        **_audit_kwargs(before, changes, audit_payload),
    )
    await db.commit()
    await db.refresh(s)
    return ServerResponse.from_model(s)


@router.delete("/{server_id}", status_code=status.HTTP_202_ACCEPTED, response_model=ServerResponse)
async def delete_server(server_id: uuid.UUID, db: DB, user: SuperAdmin) -> ServerResponse:
    """Start deleting a server; a worker finishes it (#6977).

    The server is out of its group with the answer, so an HA partner serves on its
    own from then on, and its agent is answered 404. The worker keeps the lines of
    its activity log, without the server, and takes out its leases with their
    addresses in IPAM and their names in DNS, however many there are. Until that is
    over the server is listed with ``removing: true``.
    Answers 202, not 204; a client that treats any 2xx as success is unaffected.
    If the enqueue is lost, a sweep starts the task some minutes later, and so does
    calling this again on a server already being removed.
    """
    s = await db.get(DHCPServer, server_id)
    if s is None:
        raise HTTPException(status_code=404, detail="Server not found")
    if await mark_removing(db, [s]):
        write_audit(
            db,
            user=user,
            action="delete",
            resource_type="dhcp_server",
            resource_id=str(s.id),
            resource_display=s.removing_name or s.name,
            old_value={"server_group": (await groups_left(db, [s]))[0]},
        )
    await db.commit()
    # The row was read before the lock: the worker of another delete may be done.
    s = await db.get(DHCPServer, server_id, populate_existing=True)
    if s is None:
        raise HTTPException(status_code=404, detail="Server not found")
    await start_removals([s.id])
    return ServerResponse.from_model(s)


@router.post(
    "/{server_id}/sync",
    status_code=status.HTTP_202_ACCEPTED,
    response_model=ServerSyncResponse,
)
async def sync_server(
    server_id: uuid.UUID,
    db: DB,
    user: SuperAdmin,
    adopt_existing: bool = False,
) -> ServerSyncResponse:
    """Force a config push: rebuild the bundle, enqueue an apply_config op.

    Coalesces consecutive clicks: if an ``apply_config`` op is already
    pending for this server, reuse it instead of queueing another reload.

    Rejects windows_dhcp: it has no whole-config push. Scope, pool and
    reservation edits are written to it as they are saved.

    ``adopt_existing`` (cloud/FortiGate only) opts in to overwriting a
    pre-existing provider DHCP object SpatiumDDI never created; without it a
    clobber-risk sync returns 409 so the operator can review the preflight.
    """
    s = await _server_to_change(db, server_id)
    if is_cloud(s.driver):
        # Agentless cloud/REST driver (FortiGate): no agent drains ops.
        # Do a synchronous full reconcile — push every active scope's whole
        # object to the provider. A REST failure raises CloudPushError (502)
        # and rolls the transaction back.
        if s.server_group_id is None:
            raise HTTPException(
                status_code=400,
                detail="Server is not in a group; attach it to a group with scopes first",
            )
        assert_safe_target(s.host, label="fortigate")
        scopes = list(
            (
                await db.execute(
                    select(DHCPScope).where(
                        DHCPScope.group_id == s.server_group_id,
                        DHCPScope.is_active.is_(True),
                    )
                )
            )
            .unique()
            .scalars()
            .all()
        )
        for scope in scopes:
            await push_cloud_scope_upsert(db, scope, adopt_existing=adopt_existing)
        s.last_sync_at = datetime.now(UTC)
        write_audit(
            db,
            user=user,
            action="dhcp.server.sync",
            resource_type="dhcp_server",
            resource_id=str(s.id),
            resource_display=s.name,
            new_value={"reconciled_scopes": len(scopes)},
        )
        await db.commit()
        return ServerSyncResponse(status="reconciled", scopes=len(scopes))
    if is_read_only(s.driver):
        raise HTTPException(
            status_code=400,
            detail=(
                f"driver {s.driver!r} takes no config push: scope, pool and reservation edits "
                "are written to the server as they are saved. Use /sync-leases to read from it."
            ),
        )
    bundle = await build_config_bundle(db, s)
    existing = await db.execute(
        select(DHCPConfigOp).where(
            DHCPConfigOp.server_id == s.id,
            DHCPConfigOp.op_type == "apply_config",
            DHCPConfigOp.status == "pending",
        )
    )
    op = existing.scalar_one_or_none()
    if op is None:
        op = DHCPConfigOp(
            server_id=s.id,
            op_type="apply_config",
            payload={"etag": bundle.etag},
            status="pending",
        )
        db.add(op)
        await db.flush()
    else:
        op.payload = {"etag": bundle.etag}
        await db.flush()
    collect_wake(dhcp_server_channel(s.id))
    write_audit(
        db,
        user=user,
        action="dhcp.server.sync",
        resource_type="dhcp_server",
        resource_id=str(s.id),
        resource_display=s.name,
        new_value={"etag": bundle.etag, "op_id": str(op.id)},
    )
    # #6480 — set after the last query, so the commit's flush takes the
    # audit-chain lock before this server's row (``lock_order``).
    s.config_etag = bundle.etag
    await db.commit()
    return ServerSyncResponse(status="queued", op_id=op.id, etag=bundle.etag)


@router.post("/test-windows-credentials", response_model=TestResult)
async def test_windows_credentials_endpoint(
    body: TestWindowsCredentialsRequest, db: DB, _user: SuperAdmin
) -> TestResult:
    """Dry-run WinRM probe — reach the host, run ``Get-DhcpServerVersion``.

    Two modes:
      * **Pre-save** (create/edit form) — pass plaintext ``credentials``
        and the typed ``host``. Nothing is written to the DB.
      * **Post-save** (existing server) — pass ``server_id`` only;
        stored Fernet-encrypted credentials are decrypted and used.
    """
    if body.credentials is not None:
        host = body.host
        creds = body.credentials.model_dump(exclude_none=True)
        if not creds.get("username") or not creds.get("password"):
            # Partial credentials (e.g. transport-only tweak) — merge with
            # stored if a server_id was also sent, else reject as ambiguous.
            if body.server_id is None:
                raise HTTPException(
                    status_code=400,
                    detail="Partial credentials require 'server_id' to merge with stored",
                )
            s = await db.get(DHCPServer, body.server_id)
            if s is None:
                raise HTTPException(status_code=404, detail="Server not found")
            if not s.credentials_encrypted:
                raise HTTPException(
                    status_code=400,
                    detail="Server has no stored credentials to merge against",
                )
            existing = stored_credentials_or_422(
                s.credentials_encrypted, "the user name and the password"
            )
            require_secret_for_changed_connection(
                SimpleNamespace(
                    **{
                        **WINRM_TLS_DEFAULTS,
                        **existing,
                        "host": s.host,
                        "winrm_port": winrm_port(existing),
                    }
                ),
                {**creds, "host": body.host, "winrm_port": winrm_port({**existing, **creds})},
                destination=("host", "winrm_port"),
                secrets={
                    "password": existing.get("password"),
                    "username": existing.get("username"),
                },
            )
            existing.update(creds)
            creds = existing
            host = host or s.host
        creds.setdefault("transport", "ntlm")
        creds.setdefault("use_tls", False)
        creds.setdefault("verify_tls", False)
        # #426: HTTPS WinRM listens on 5986, not 5985 — derive the port
        # default from the (now-resolved) use_tls flag.
        creds.setdefault("winrm_port", 5986 if creds.get("use_tls") else 5985)
    elif body.server_id is not None:
        s = await db.get(DHCPServer, body.server_id)
        if s is None:
            raise HTTPException(status_code=404, detail="Server not found")
        if not s.credentials_encrypted:
            raise HTTPException(status_code=400, detail="Server has no stored credentials to test")
        creds = stored_credentials_or_422(s.credentials_encrypted, "the user name and the password")
        require_secret_for_changed_connection(
            s,
            {"host": body.host},
            destination=("host",),
            secrets={"password": creds.get("password"), "username": creds.get("username")},
        )
        host = body.host or s.host
    else:
        raise HTTPException(
            status_code=400,
            detail="Provide either 'credentials' (dry-run) or 'server_id' (stored)",
        )

    if not host:
        raise HTTPException(status_code=400, detail="host is required")
    ok, msg = await test_winrm_credentials(host, creds)
    return TestResult(ok=ok, message=msg)


@router.post("/test-fortigate-credentials", response_model=TestResult)
async def test_fortigate_credentials_endpoint(
    body: TestFortiGateCredentialsRequest, db: DB, _user: SuperAdmin
) -> TestResult:
    """Dry-run FortiOS probe — reach the FortiGate, list L3 interfaces."""
    from app.core.crypto import decrypt_dict  # noqa: PLC0415

    if body.credentials is not None:
        creds = body.credentials.model_dump(exclude_none=True)
        host = body.host
        port = body.port
        if not creds.get("api_token"):
            # Partial creds (e.g. vdom-only tweak) — merge with stored.
            if body.server_id is None:
                raise HTTPException(
                    status_code=400,
                    detail="Partial credentials require 'server_id' to merge with stored",
                )
            s = await db.get(DHCPServer, body.server_id)
            if s is None:
                raise HTTPException(status_code=404, detail="Server not found")
            if not s.credentials_encrypted:
                raise HTTPException(
                    status_code=400,
                    detail="Server has no stored credentials to merge against",
                )
            existing = stored_credentials_or_422(s.credentials_encrypted, "the API token")
            require_secret_for_changed_connection(
                SimpleNamespace(
                    **{**VERIFY_TLS_DEFAULTS, **existing, "host": s.host, "port": s.port}
                ),
                {**creds, "host": body.host, "port": body.port},
                destination=("host", "port"),
                secrets={"api_token": existing.get("api_token")},
            )
            existing.update(creds)
            creds = existing
            host = host or s.host
            port = body.port or s.port
        elif body.server_id is not None and creds.get("ca_bundle_pem") is None:
            # A newly typed token, the CA bundle box left blank: blank keeps
            # the stored bundle on Save, so the test uses it too. Only the
            # bundle is taken from the stored blob, never the stored token.
            s = await db.get(DHCPServer, body.server_id)
            if s is None:
                raise HTTPException(status_code=404, detail="Server not found")
            if s.credentials_encrypted:
                try:
                    bundle = decrypt_dict(s.credentials_encrypted).get("ca_bundle_pem")
                except ValueError:
                    bundle = None  # unreadable blob: a new token must still be testable
                if bundle:
                    creds["ca_bundle_pem"] = bundle
        creds.setdefault("vdom", "root")
        creds.setdefault("verify_tls", True)
    elif body.server_id is not None:
        s = await db.get(DHCPServer, body.server_id)
        if s is None:
            raise HTTPException(status_code=404, detail="Server not found")
        if not s.credentials_encrypted:
            raise HTTPException(status_code=400, detail="Server has no stored credentials to test")
        creds = stored_credentials_or_422(s.credentials_encrypted, "the API token")
        require_secret_for_changed_connection(
            s,
            {"host": body.host, "port": body.port},
            destination=("host", "port"),
            secrets={"api_token": creds.get("api_token")},
        )
        host = body.host or s.host
        port = body.port or s.port
    else:
        raise HTTPException(
            status_code=400,
            detail="Provide either 'credentials' (dry-run) or 'server_id' (stored)",
        )

    if not host:
        raise HTTPException(status_code=400, detail="host is required")
    assert_safe_target(host, label="fortigate")
    ok, msg = await test_fortigate_credentials(host, port, creds)
    return TestResult(ok=ok, message=msg)


@router.get("/{server_id}/fortigate-interfaces", response_model=list[FortiGateInterface])
@token_outbound
async def fortigate_interfaces(
    server_id: uuid.UUID, db: DB, _user: SuperAdmin
) -> list[FortiGateInterface]:
    """Preflight: list the FortiGate's L3 interfaces + which managed scope
    each one's CIDR matches, so the operator sees what will bind before sync.
    """
    import ipaddress as _ipaddress  # noqa: PLC0415

    s = await db.get(DHCPServer, server_id)
    if s is None:
        raise HTTPException(status_code=404, detail="Server not found")
    if s.driver not in CLOUD_DHCP_DRIVERS:
        raise HTTPException(
            status_code=400,
            detail=f"driver {s.driver!r} is not a FortiGate server",
        )
    assert_safe_target(s.host, label="fortigate")
    driver = get_driver(s.driver)
    try:
        ifaces = await driver.list_interfaces(s)  # type: ignore[attr-defined]
    except Exception as exc:  # noqa: BLE001 — surface the FortiOS error cleanly
        raise HTTPException(
            status_code=502, detail=f"FortiGate interface query failed: {exc}"
        ) from exc

    # Build a CIDR → (subnet_id, scope_id) map for this server's group so we
    # can annotate which interface will bind to which scope. Also collect the
    # set of FortiOS mkeys SpatiumDDI already owns (from every scope's
    # provider_refs for THIS server) so the preflight can tell an adopt-safe
    # managed object apart from an operator's unmanaged one.
    scope_map: dict[str, tuple[uuid.UUID, uuid.UUID]] = {}
    owned_mkeys: set[int] = set()
    if s.server_group_id is not None:
        rows = (
            await db.execute(
                select(
                    DHCPScope.id,
                    DHCPScope.subnet_id,
                    DHCPScope.provider_refs,
                    Subnet.network,
                )
                .join(Subnet, Subnet.id == DHCPScope.subnet_id)
                .where(
                    DHCPScope.group_id == s.server_group_id,
                    DHCPScope.is_active.is_(True),
                )
            )
        ).all()
        for scope_id, subnet_id, provider_refs, network in rows:
            try:
                key = str(_ipaddress.ip_network(str(network), strict=False))
            except (ValueError, TypeError):
                continue
            scope_map[key] = (subnet_id, scope_id)
            ref = (provider_refs or {}).get(str(s.id)) if provider_refs else None
            if isinstance(ref, dict):
                try:
                    owned_mkeys.add(int(ref["mkey"]))
                except (KeyError, TypeError, ValueError):
                    # A ref with a missing or non-numeric mkey means we never
                    # successfully pushed this scope to the FortiGate, so there
                    # is no object of ours to claim. Leaving it out of
                    # owned_mkeys is the correct outcome: any DHCP server the
                    # preflight finds on that interface is then reported as
                    # unmanaged, which is the safe side to err on (we refuse to
                    # adopt it rather than silently clobbering operator config).
                    pass

    out: list[FortiGateInterface] = []
    for iface in ifaces:
        try:
            key = str(_ipaddress.ip_network(iface["cidr"], strict=False))
        except (ValueError, TypeError):
            key = iface.get("cidr", "")
        match = scope_map.get(key)
        existing_raw = iface.get("existing_dhcp_server")
        existing: FortiGateExistingDHCPServer | None = None
        if isinstance(existing_raw, dict):
            mkey = existing_raw.get("mkey")
            existing = FortiGateExistingDHCPServer(
                mkey=mkey,
                ip_range_count=int(existing_raw.get("ip_range_count", 0) or 0),
                reserved_count=int(existing_raw.get("reserved_count", 0) or 0),
                option_count=int(existing_raw.get("option_count", 0) or 0),
                managed=(isinstance(mkey, int) and mkey in owned_mkeys),
            )
        out.append(
            FortiGateInterface(
                name=iface.get("name", ""),
                cidr=iface.get("cidr", ""),
                ip=iface.get("ip", ""),
                netmask=iface.get("netmask", ""),
                status=iface.get("status", ""),
                alias=iface.get("alias", ""),
                matched_subnet_id=match[0] if match else None,
                matched_scope_id=match[1] if match else None,
                existing_dhcp_server=existing,
            )
        )
    return out


@router.post("/{server_id}/sync-leases", response_model=SyncLeasesResponse)
async def sync_leases_now(server_id: uuid.UUID, db: DB, user: SuperAdmin) -> SyncLeasesResponse:
    """Poll the DHCP server for current leases and reconcile into the DB.

    Only valid for agentless drivers (windows_dhcp, fortigate). Agent-based
    drivers stream lease events continuously and don't need polling.
    """
    s = await _server_to_change(db, server_id)
    if not is_agentless(s.driver):
        # Agent-based drivers (Kea) stream lease events continuously and pick
        # up scope/config changes through the ConfigBundle long-poll, so there
        # is nothing to *pull*. Returning 400 here made the IPAM "Sync → DHCP"
        # action look broken for operators whose subnet is backed by a Kea
        # appliance (#453) — the modal fans this endpoint out to every server
        # behind the subnet, agent-based ones included. Instead, nudge the
        # agent to re-poll its config now so the subnet/scope definition
        # converges immediately, and return a no-op result with an explanatory
        # note rather than an error.
        await publish_wake(*dhcp_wake_channels(s))
        return SyncLeasesResponse(
            server_leases=0,
            imported=0,
            refreshed=0,
            ipam_created=0,
            ipam_refreshed=0,
            out_of_scope=0,
            errors=[],
            note=(
                f"{s.driver} is agent-based: leases stream live from the agent and the "
                "scope/subnet definition converges automatically via the agent's config "
                "poll. Nudged the agent to re-poll now."
            ),
        )
    # Recounted below, just before commit: the recount holds the audit-chain
    # lock and subnet / block row locks until commit, and the MAC-block
    # reconcile that follows is another WinRM call (#3345, #3354).
    result = await pull_leases_from_server(db, s, apply=True, recount=False)
    if result.server_written:
        raise HTTPException(
            status_code=409,
            detail=(
                "SpatiumDDI was writing to this server while it was being read, so nothing "
                "was changed; run Sync again once the save is done."
            ),
        )
    if result.busy:
        # #2262 — the scheduled pull (or another Sync) is reconciling this
        # server right now; two at once used to insert the same lease twice.
        raise HTTPException(
            status_code=409,
            detail="A lease pull for this server is already running; try again shortly.",
        )

    # #6208 — commit before the next call to the server: the pull holds its
    # addresses, reservations and zones, and a delete beside it would wait out
    # the WinRM round trip for them. The recount below takes a second commit.
    await db.commit()

    # Reconcile the server's MAC deny-filter list against the group's
    # active blocks while we're already holding the WinRM session up.
    # Any driver error here is reported as an extra entry in `errors`
    # rather than failing the whole sync — lease pull is the primary
    # job; mac-block reconciliation is a best-effort piggy-back.
    mac_added = 0
    mac_removed = 0
    # #6281 — one deny-list sync per server at a time, locked before the
    # blocks are read. The lock lasts until this request commits.
    sync_mac = s.server_group_id is not None and enforces_mac_blocks(s.driver)
    if s.server_group_id is not None and not enforces_mac_blocks(s.driver):
        # #7468 — nothing is sent; say so when there is a block to enforce.
        if await has_active_mac_blocks(db, s.server_group_id):
            result.warnings.append(not_enforced_text([s.name]))
    if sync_mac and not await try_lock_deny_sync(db, s.id):
        result.warnings.append(
            f"{s.name}: a MAC block sync is already running, so this Sync left the Deny list to it."
        )
        sync_mac = False
    if sync_mac:
        # The sync that held the lock may have written these since the row was read.
        await db.refresh(s, ["mac_blocks_pushed", "deny_filter_state", "deny_legacy_blocks"])
        now = datetime.now(UTC)
        mb_rows = list(
            (
                await db.execute(
                    select(DHCPMACBlock).where(
                        DHCPMACBlock.group_id == s.server_group_id,
                        DHCPMACBlock.enabled.is_(True),
                        or_(
                            DHCPMACBlock.expires_at.is_(None),
                            DHCPMACBlock.expires_at > now,
                        ),
                    )
                )
            )
            .scalars()
            .all()
        )
        desired = [
            MACBlockDef(
                mac_address=str(r.mac_address).lower(),
                reason=r.reason or "other",
                description=r.description or "",
            )
            for r in mb_rows
        ]
        # Called with no blocks too, unlike the periodic task (#4759): it
        # removes only what SpatiumDDI added, and reads the other entries for
        # the MAC Blocks page.
        if desired:
            # Set before the call: a partly refused change has still pushed
            # entries that a later unblock must remove.
            s.mac_blocks_pushed = True
        try:
            driver = get_driver(s.driver)
            outcome = await driver.sync_mac_blocks(s, desired=desired)
        except Exception as exc:  # noqa: BLE001 — don't fail the lease sync
            result.errors.append(f"sync_mac_blocks failed: {exc}")
            seen = exc.result if isinstance(exc, MACSyncError) else None
            s.deny_filter_state = deny_state(s.deny_filter_state, seen, str(exc))
            if seen is not None:
                s.deny_legacy_blocks = list(seen.legacy_pending) or None
        else:
            mac_added, mac_removed = outcome.added, outcome.removed
            s.mac_blocks_pushed = bool(desired)
            s.deny_filter_state = deny_state(s.deny_filter_state, outcome, None)
            s.deny_legacy_blocks = list(outcome.legacy_pending) or None
            warning = other_entries_warning(s.name, outcome)
            if warning:
                result.warnings.append(warning)

    write_audit(
        db,
        user=user,
        action="dhcp.server.sync-leases",
        resource_type="dhcp_server",
        resource_id=str(s.id),
        resource_display=s.name,
        new_value={
            "server_leases": result.server_leases,
            "imported": result.imported,
            "refreshed": result.refreshed,
            "removed": result.removed,
            "ipam_created": result.ipam_created,
            "ipam_refreshed": result.ipam_refreshed,
            "ipam_revoked": result.ipam_revoked,
            "out_of_scope": result.out_of_scope,
            "scopes_imported": result.scopes_imported,
            "scopes_refreshed": result.scopes_refreshed,
            "scopes_skipped_no_subnet": result.scopes_skipped_no_subnet,
            "pools_synced": result.pools_synced,
            "statics_synced": result.statics_synced,
            "pools_removed": result.pools_removed,
            "statics_removed": result.statics_removed,
            "addresses_kept": result.addresses_kept,
            "scopes_deferred": result.scopes_deferred,
            "mac_blocks_added": mac_added,
            "mac_blocks_removed": mac_removed,
            "errors": result.errors[:20],
            "warnings": result.warnings[:20],
        },
    )
    await recount_subnets_and_blocks(db, result.touched_subnet_ids)
    await db.commit()
    return SyncLeasesResponse(
        server_leases=result.server_leases,
        imported=result.imported,
        refreshed=result.refreshed,
        removed=result.removed,
        ipam_created=result.ipam_created,
        ipam_refreshed=result.ipam_refreshed,
        ipam_revoked=result.ipam_revoked,
        out_of_scope=result.out_of_scope,
        scopes_imported=result.scopes_imported,
        scopes_refreshed=result.scopes_refreshed,
        scopes_skipped_no_subnet=result.scopes_skipped_no_subnet,
        pools_synced=result.pools_synced,
        statics_synced=result.statics_synced,
        pools_removed=result.pools_removed,
        statics_removed=result.statics_removed,
        addresses_kept=result.addresses_kept,
        scopes_deferred=result.scopes_deferred,
        mac_blocks_added=mac_added,
        mac_blocks_removed=mac_removed,
        errors=result.errors,
        warnings=result.warnings,
    )


@router.post("/{server_id}/approve", response_model=ServerResponse)
async def approve_server(server_id: uuid.UUID, db: DB, user: SuperAdmin) -> ServerResponse:
    s = await _server_to_change(db, server_id)
    s.agent_approved = True
    collect_wake(dhcp_server_channel(s.id))
    write_audit(
        db,
        user=user,
        action="dhcp.server.approve",
        resource_type="dhcp_server",
        resource_id=str(s.id),
        resource_display=s.name,
    )
    await db.commit()
    await db.refresh(s)
    return ServerResponse.from_model(s)


# ── Maintenance mode (issue #182) ────────────────────────────────────


class MaintenancePauseRequest(BaseModel):
    """Body for ``POST /dhcp/servers/{id}/pause`` — reason is optional but
    strongly encouraged so the audit trail explains *why* an operator
    took a server offline."""

    reason: str | None = None


@router.post("/{server_id}/pause", response_model=ServerResponse)
async def pause_server(
    server_id: uuid.UUID,
    body: MaintenancePauseRequest,
    db: DB,
    user: SuperAdmin,
) -> ServerResponse:
    """Mark this DHCP server as in operator-set maintenance mode.

    Effects of the flag:
      * pending DHCPConfigOp rows aren't shipped to the agent
      * heartbeat-stale alerts auto-resolve and won't re-fire
      * HA peer accounting treats the server as expected-but-quiet
    The container itself isn't stopped from this endpoint; appliance
    deployments use the supervisor to act on the flag (planned), and
    docker / k8s operators stop the container however they normally
    would. The point is to silence the noise about it.
    """
    s = await _server_to_change(db, server_id)
    # Idempotent — re-pausing an already-paused server just refreshes
    # the reason (operator may have figured out *why* mid-window and
    # wants the audit trail updated). started_at stays anchored on the
    # original transition so the UI's "Paused 2h ago" doesn't reset.
    was_paused = s.maintenance_mode
    s.maintenance_mode = True
    if not was_paused:
        s.maintenance_started_at = datetime.now(UTC)
    if body.reason is not None:
        s.maintenance_reason = body.reason.strip() or None
    write_audit(
        db,
        user=user,
        action=(
            "dhcp.server.maintenance_entered"
            if not was_paused
            else "dhcp.server.maintenance_updated"
        ),
        resource_type="dhcp_server",
        resource_id=str(s.id),
        resource_display=s.name,
        new_value={"reason": s.maintenance_reason},
    )
    await db.commit()
    await db.refresh(s)
    return ServerResponse.from_model(s)


@router.post("/{server_id}/resume", response_model=ServerResponse)
async def resume_server(
    server_id: uuid.UUID,
    db: DB,
    user: SuperAdmin,
) -> ServerResponse:
    """Exit maintenance mode — pending ops resume shipping, alerts
    fire normally, HA accounting treats the server as live again.

    Operator is expected to have already started the container if
    they stopped it themselves; we don't dispatch a start command
    from here (it'd be too easy to surprise someone whose container
    is intentionally still down).
    """
    s = await _server_to_change(db, server_id)
    if not s.maintenance_mode:
        # Idempotent — already running normally. Return current state
        # without writing an audit row.
        return ServerResponse.from_model(s)
    s.maintenance_mode = False
    s.maintenance_started_at = None
    s.maintenance_reason = None
    # Resuming flips pending-op shipping back on, so wake the long-poll
    # immediately. (Pause must NOT wake — it only quiets the server.)
    collect_wake(dhcp_server_channel(s.id))
    write_audit(
        db,
        user=user,
        action="dhcp.server.maintenance_exited",
        resource_type="dhcp_server",
        resource_id=str(s.id),
        resource_display=s.name,
    )
    await db.commit()
    await db.refresh(s)
    return ServerResponse.from_model(s)


# ── Server Detail modal endpoints (issue #181) ───────────────────────
#
# Mirrors the per-server endpoints on the DNS side (zone-state /
# pending-ops / recent-events / rendered-config). The DHCP equivalents
# are simpler: no per-zone state since Kea bundles are applied
# atomically, no agent-pushed rendered config snapshot (we render from
# the current bundle on demand). Used by the DHCP ServerDetailModal in
# the frontend; same shape contract as DNS so the UI tabs feel
# identical.


class DHCPPendingOpEntry(BaseModel):
    op_id: str
    op_type: str
    status: str
    attempts: int
    error_msg: str | None
    created_at: datetime
    acked_at: datetime | None

    @field_validator("op_id", mode="before")
    @classmethod
    def _coerce_op_id(cls, v: object) -> str:
        return str(v)


class DHCPPendingOpsResponse(BaseModel):
    server_id: uuid.UUID
    counts: dict[str, int]
    items: list[DHCPPendingOpEntry]


@router.get(
    "/{server_id}/pending-ops",
    response_model=DHCPPendingOpsResponse,
)
async def get_server_pending_ops(
    server_id: uuid.UUID, db: DB, _: CurrentUser, limit: int = 50
) -> DHCPPendingOpsResponse:
    """Queued / in-flight / recently-applied / failed config ops.

    Drives the ServerDetailModal's "Sync" tab. The counts dict keys
    on ``status`` (``pending`` / ``in_flight`` / ``applied`` /
    ``failed``). Items are ordered by ``created_at DESC`` and capped
    at ``limit``.
    """
    server = await db.get(DHCPServer, server_id)
    if server is None:
        raise HTTPException(status_code=404, detail="Server not found")

    counts_res = await db.execute(
        select(DHCPConfigOp.status, func.count())
        .where(DHCPConfigOp.server_id == server_id)
        .group_by(DHCPConfigOp.status)
    )
    counts: dict[str, int] = {row[0]: int(row[1]) for row in counts_res.all()}

    ops_res = await db.execute(
        select(DHCPConfigOp)
        .where(DHCPConfigOp.server_id == server_id)
        .order_by(DHCPConfigOp.created_at.desc())
        .limit(limit)
    )
    items = [
        DHCPPendingOpEntry(
            op_id=str(op.id),
            op_type=op.op_type,
            status=op.status,
            attempts=op.attempts,
            error_msg=op.error_msg,
            created_at=op.created_at,
            acked_at=op.acked_at,
        )
        for op in ops_res.scalars().all()
    ]
    return DHCPPendingOpsResponse(
        server_id=server.id,
        counts=counts,
        items=items,
    )


class DHCPServerEventEntry(BaseModel):
    id: str
    timestamp: datetime
    user_display_name: str
    action: str
    resource_type: str
    resource_display: str
    result: str

    @field_validator("id", mode="before")
    @classmethod
    def _coerce_id(cls, v: object) -> str:
        return str(v)


class DHCPServerEventsResponse(BaseModel):
    server_id: uuid.UUID
    items: list[DHCPServerEventEntry]


@router.get(
    "/{server_id}/recent-events",
    response_model=DHCPServerEventsResponse,
)
async def get_server_recent_events(
    server_id: uuid.UUID, db: DB, _: CurrentUser, limit: int = 50
) -> DHCPServerEventsResponse:
    """Audit-log rows where ``resource_id`` matches this DHCP server.

    Drives the ServerDetailModal's "Events" tab. Matches the DNS
    side's contract verbatim.
    """
    server = await db.get(DHCPServer, server_id)
    if server is None:
        raise HTTPException(status_code=404, detail="Server not found")

    rows = (
        (
            await db.execute(
                select(AuditLog)
                .where(AuditLog.resource_id == str(server_id))
                .order_by(AuditLog.timestamp.desc())
                .limit(limit)
            )
        )
        .scalars()
        .all()
    )
    items = [
        DHCPServerEventEntry(
            id=str(r.id),
            timestamp=r.timestamp,
            user_display_name=r.user_display_name,
            action=r.action,
            resource_type=r.resource_type,
            resource_display=r.resource_display,
            result=r.result,
        )
        for r in rows
    ]
    return DHCPServerEventsResponse(server_id=server.id, items=items)


class DHCPRenderedConfigResponse(BaseModel):
    server_id: uuid.UUID
    driver: str
    etag: str
    rendered_at: datetime
    # Kea config as JSON text. Empty for drivers with no config push (windows_dhcp)
    # which have no on-disk config we render.
    config: str


@router.get(
    "/{server_id}/rendered-config",
    response_model=DHCPRenderedConfigResponse,
)
async def get_server_rendered_config(
    server_id: uuid.UUID, db: DB, _: CurrentUser
) -> DHCPRenderedConfigResponse:
    """Render this server's current ConfigBundle through its driver.

    A **preview** of what is in flight — the subnets, pools, classes,
    options and group tunables the agent will apply — not a copy of the
    file it writes. The driver-side render deliberately omits the daemon
    plumbing the agent adds (control socket, hooks, timers, expired-lease
    processing, the full logger block) and does not parse as a Kea config
    on its own. Useful for checking a setting took without SSHing into the
    agent; not for diffing against ``kea-dhcp4.conf``.

    Drivers with no config push (``windows_dhcp``) return an empty ``config``
    payload since there's no rendered config to show; the UI tab handles
    that case.
    """
    server = await db.get(DHCPServer, server_id)
    if server is None:
        raise HTTPException(status_code=404, detail="Server not found")

    if is_read_only(server.driver):
        return DHCPRenderedConfigResponse(
            server_id=server.id,
            driver=server.driver,
            etag="",
            rendered_at=datetime.now(UTC),
            config="",
        )

    bundle = await build_config_bundle(db, server)
    try:
        driver = get_driver(server.driver)
    except KeyError as exc:
        raise HTTPException(
            status_code=400,
            detail=f"unknown driver {server.driver!r}",
        ) from exc
    rendered = driver.render_config(bundle)
    return DHCPRenderedConfigResponse(
        server_id=server.id,
        driver=server.driver,
        etag=bundle.etag,
        rendered_at=bundle.generated_at,
        config=rendered,
    )


@router.get("/{server_id}/leases", response_model=Page[LeaseResponse])
async def list_leases(
    server_id: uuid.UUID,
    db: DB,
    _: CurrentUser,
    search: str | None = Query(None, description="substring over ip / mac / hostname"),
    state: str | None = Query(None, description="exact lease state filter"),
    device_class: str | None = None,
    subnet_id: uuid.UUID | None = Query(None, description="leases of this subnet's scopes"),
    page: int = Query(1, ge=1, le=MAX_PAGE),
    page_size: int = Query(DEFAULT_PAGE_SIZE, ge=1, le=MAX_PAGE_SIZE),
) -> Page[LeaseResponse]:
    """Leases for a server, server-side paginated (#455), enriched with OUI
    vendor + fingerbank device class (#373).

    A busy server's older leases used to be unreachable past the most-recent N.
    ``search`` matches ip / mac / hostname; ``state`` and ``device_class`` are
    exact filters (the latter joins the fingerprint table so the page lands on
    matching rows). When fingerprinting is off the device fields are blank.
    ``subnet_id`` keeps the leases whose scope is on that subnet (#6553).
    """
    s = await db.get(DHCPServer, server_id)
    if s is None:
        raise HTTPException(status_code=404, detail="Server not found")
    q = apply_lease_filters(
        select(DHCPLease).where(DHCPLease.server_id == server_id),
        search=search,
        state=state,
        device_class=device_class,
    ).order_by(DHCPLease.last_seen_at.desc())
    if subnet_id:
        q = q.where(
            DHCPLease.scope_id.in_(select(DHCPScope.id).where(DHCPScope.subnet_id == subnet_id))
        )
    rows, total = await paginate(db, q, page=page, page_size=page_size)
    await enrich_leases(db, rows)
    return Page[LeaseResponse](
        items=[LeaseResponse.model_validate(lease) for lease in rows],
        total=total,
        page=page,
        page_size=page_size,
    )


@router.delete(
    "/{server_id}/leases/{lease_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    response_model=None,
)
async def delete_lease(server_id: uuid.UUID, lease_id: uuid.UUID, db: DB, user: SuperAdmin) -> Any:
    """Manually delete a single lease + its ``auto_from_lease`` IPAM mirror.

    Agent-based (Kea) servers have no absence-delete reconciler (pull_leases is
    agentless-only), so an ``expired`` lease otherwise lingers in the view until
    the 24h GC sweep — this lets an operator drop one now (#478). Scoped to the
    lease's own subnet so an overlapping same-address mirror in another
    IPSpace/VRF is untouched; stamps ``removed`` history, revokes any DDNS the
    mirror published, and audits.
    """
    lease = await db.get(DHCPLease, lease_id)
    if lease is None or lease.server_id != server_id:
        raise HTTPException(status_code=404, detail="Lease not found")

    # Shared teardown: resolve the lease's subnet (scope-FK-first / prefix-match),
    # revoke any DDNS the mirror published, delete the auto_from_lease mirror, stamp
    # ``removed`` history, delete the lease. Same helper the pull-leases
    # absence-delete branch and scope deletion use (#329, DRY).
    from app.services.dhcp.lease_cleanup import purge_lease

    ip = str(lease.ip_address)
    mirror_removed = await purge_lease(db, lease)
    write_audit(
        db,
        user=user,
        action="delete",
        resource_type="dhcp_lease",
        resource_id=str(lease_id),
        resource_display=ip,
        new_value={"ip_address": ip, "mirror_removed": mirror_removed},
    )
    await db.commit()
    return None


# --- Per-server stats (#195) ------------------------------------------------
# The range -> window/bucket maps + the active-lease count live in
# app.services.dhcp.stats so this endpoint and the find_dhcp_server_stats MCP
# tool stay in lockstep.


class DHCPRateBucket(BaseModel):
    """One time bucket of DHCP message-type counts (#195) and loss (#980).

    The 7 message-type keys are the pinned #195 contract — ``inform`` is
    summed in the DB but dropped here to match it. The two loss counters
    were added by #980 and are ``None``, never 0, when no sample in the
    bucket reported them: an agent older than #980 measures neither, and a
    bucket of zeroes from such an agent is the false "nothing was lost" this
    endpoint exists to stop showing.
    """

    ts: datetime
    discover: int
    offer: int
    request: int
    ack: int
    nak: int
    decline: int
    release: int
    # Packets Kea read and discarded (unparseable, DROP class, no subnet).
    receive_drop: int | None = None
    # Packets the kernel dropped before Kea could read them, because its
    # receive buffer was full. The one that moves when a node is short of
    # CPU; ``receive_drop`` stays at 0 through exactly that failure.
    socket_drop: int | None = None
    # #2889 — DHCPv4 requests Kea read and then evicted from its packet
    # queue under a burst. Loss like ``socket_drop``.
    queue_evicted: int | None = None


class DHCPServerStatsResponse(BaseModel):
    leases_active: int
    range: str
    bucket_seconds: int
    rate_buckets: list[DHCPRateBucket]


class DiscoverSource(BaseModel):
    """One client MAC or relay the DISCOVER watch reported (#4737)."""

    kind: str  # "mac" | "relay"
    subject: str  # the client MAC, or the relay address
    giaddr: str | None = None
    discovers: int
    per_minute: float
    distinct_macs: int | None = None  # relays only
    window_seconds: int
    window_end: datetime
    subnet: str | None = None
    scope_name: str | None = None


class DiscoverSourcesResponse(BaseModel):
    server_id: uuid.UUID
    sources: list[DiscoverSource]


@router.get("/{server_id}/discover-sources", response_model=DiscoverSourcesResponse)
async def get_server_discover_sources(
    server_id: uuid.UUID,
    db: DB,
    _: CurrentUser,
    kind: str | None = Query(None, pattern="^(mac|relay)$"),
    min_per_minute: float = Query(0, ge=0, le=1_000_000),
) -> DiscoverSourcesResponse:
    """The client MACs and relays the agent's DISCOVER watch reported recently (#4737).

    The same readings the ``dhcp_discover_flood`` alert evaluates, highest rate
    first. A source resolving to a scope in the Trash, or to one with no live
    dynamic pool, is left out, as it is for the alert. Empty for an agent that
    does not run the watch. Read-only: no audit row.
    """
    if await db.get(DHCPServer, server_id) is None:
        raise HTTPException(status_code=404, detail="Server not found")
    readings = await discover_rates.list_readings(
        db, kind=kind, server_id=server_id, min_per_minute=min_per_minute
    )
    return DiscoverSourcesResponse(
        server_id=server_id,
        sources=[DiscoverSource(**discover_rates.source_dict(r)) for r in readings],
    )


@router.get("/{server_id}/memory-history", response_model=MemoryHistory)
async def get_server_memory_history(
    server_id: uuid.UUID,
    db: DB,
    _: CurrentUser,
    hours: int = Query(6, ge=1, le=MAX_HISTORY_HOURS),
) -> MemoryHistory:
    """#4193 — the agent's memory samples (container used / peak, Kea and agent
    RSS), one per minute, for the Server modal's sparkline. Empty for an agent
    that does not report memory."""
    if await db.get(DHCPServer, server_id) is None:
        raise HTTPException(status_code=404, detail="Server not found")
    return await memory_history(db, DHCPMetricSample, server_id, hours)


@router.get("/{server_id}/stats", response_model=DHCPServerStatsResponse)
async def get_server_stats(
    server_id: uuid.UUID,
    db: DB,
    _: CurrentUser,
    range: str = "1h",
) -> DHCPServerStatsResponse:
    """Lease-rate timeseries + active lease count for the modal Stats tab (#195).

    Aggregates ``DHCPMetricSample`` (agent-reported Kea pkt4 counter deltas)
    into fixed time buckets, plus the current active lease count. Read-only:
    no audit_log write (this endpoint performs no mutation).

    Empty servers / windows return ``leases_active`` and an empty
    ``rate_buckets`` list without error — the UI shows a "no activity"
    empty state. ``date_bin`` emits rows only for buckets that have samples
    (sparse), so empty windows naturally yield ``[]``; the client renders
    whatever points exist. Agentless (windows_dhcp, fortigate) servers are not
    special-cased — they return synced ``leases_active`` and empty
    ``rate_buckets`` (no Kea metric stream); the frontend hides the tab for
    them anyway.
    """
    if range not in STATS_WINDOW_SECONDS:
        raise HTTPException(
            status_code=400,
            detail=f"range must be one of {sorted(STATS_WINDOW_SECONDS)}",
        )
    server = await db.get(DHCPServer, server_id)
    if server is None:
        raise HTTPException(status_code=404, detail="Server not found")

    bucket_s = STATS_BUCKET_SECONDS[range]
    since = datetime.now(UTC) - timedelta(seconds=STATS_WINDOW_SECONDS[range])

    leases_active = await active_lease_count(db, server_id)

    # Bucketed message-type sums. date_bin anchors buckets on stable
    # boundaries across requests (same pattern as /metrics/dhcp/timeseries).
    # coalesce keeps the per-bucket sums non-null so the rows map straight to
    # ints (matches the find_dhcp_server_stats tool's SQL-side null handling).
    bucket_col = func.date_bin(
        timedelta(seconds=bucket_s),
        DHCPMetricSample.bucket_at,
        datetime(2000, 1, 1, tzinfo=UTC),
    ).label("ts")
    stmt = (
        select(
            bucket_col,
            func.coalesce(func.sum(DHCPMetricSample.discover), 0).label("discover"),
            func.coalesce(func.sum(DHCPMetricSample.offer), 0).label("offer"),
            func.coalesce(func.sum(DHCPMetricSample.request), 0).label("request"),
            func.coalesce(func.sum(DHCPMetricSample.ack), 0).label("ack"),
            func.coalesce(func.sum(DHCPMetricSample.nak), 0).label("nak"),
            func.coalesce(func.sum(DHCPMetricSample.decline), 0).label("decline"),
            func.coalesce(func.sum(DHCPMetricSample.release), 0).label("release"),
            # #980 — deliberately NOT coalesced. SUM over an all-NULL group
            # is NULL, which is the answer: nothing in this bucket measured
            # loss. A partially-measured bucket sums the samples that did.
            func.sum(DHCPMetricSample.receive_drop).label("receive_drop"),
            func.sum(DHCPMetricSample.socket_drop).label("socket_drop"),
            func.sum(DHCPMetricSample.queue_evicted).label("queue_evicted"),
        )
        .where(DHCPMetricSample.server_id == server_id)
        .where(DHCPMetricSample.bucket_at >= since)
        .where(counted_minute(DHCPMetricSample))
        .group_by(bucket_col)
        .order_by(bucket_col)
    )
    rows = (await db.execute(stmt)).all()
    rate_buckets = [
        DHCPRateBucket(
            ts=r._mapping["ts"],
            discover=int(r.discover or 0),
            offer=int(r.offer or 0),
            request=int(r.request or 0),
            ack=int(r.ack or 0),
            nak=int(r.nak or 0),
            decline=int(r.decline or 0),
            release=int(r.release or 0),
            # ``is None`` rather than ``or``: 0 is a real, measured value.
            receive_drop=None if r.receive_drop is None else int(r.receive_drop),
            socket_drop=None if r.socket_drop is None else int(r.socket_drop),
            queue_evicted=None if r.queue_evicted is None else int(r.queue_evicted),
        )
        for r in rows
    ]
    return DHCPServerStatsResponse(
        leases_active=int(leases_active),
        range=range,
        bucket_seconds=bucket_s,
        rate_buckets=rate_buckets,
    )
