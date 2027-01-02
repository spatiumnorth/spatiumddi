"""DHCP scope CRUD. Group-centric: scopes belong to DHCPServerGroup, not
individual servers. Routes live under ``/subnets/{subnet_id}/dhcp-scopes``
(for the IPAM-side pivot) and ``/scopes/{id}``.
"""

from __future__ import annotations

import ipaddress
import uuid
from collections.abc import Callable
from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, field_validator, model_validator
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import DB, CurrentUser, ensure_superadmin
from app.api.v1.dhcp._audit import write_audit
from app.api.v1.dhcp._failover_schemas import ScopeServingResponse
from app.api.v1.dhcp.phone_profiles import refuse_scope_removal_orphaning_classes
from app.api.v1.dhcp.pxe_profiles import refuse_if_pxe_pools_lose_class
from app.core.address_text import parse_address
from app.core.agent_wake import collect_wake, dhcp_group_channel
from app.core.permissions import require_resource_permission, user_has_permission
from app.core.update_nulls import changed_keys, snapshot
from app.models.dhcp import (
    DHCPPool,
    DHCPPXEProfile,
    DHCPScope,
    DHCPServer,
    DHCPServerGroup,
)
from app.models.ipam import Subnet
from app.services.ai.operations import get_operation
from app.services.ai.operations_risky import DeleteScopeArgs
from app.services.approvals.gate import gate_or_execute
from app.services.dhcp.kea_limits import cache_threshold_problem
from app.services.dhcp.option_spelling import group_raw_codes
from app.services.dhcp.option_validation import (
    RAW_CODES_KEA,
    changes_raw_code,
    normalize_options,
    option_key_code,
    validate_options,
)
from app.services.dhcp.radvd import validate_ra_interface
from app.services.dhcp.scope_overlap import find_overlapping_active_scopes
from app.services.dhcp.static_ipam import scope_alias_count
from app.services.dhcp.windows_failover_report import scope_serving_report
from app.services.dhcp.windows_writethrough import (
    WindowsPlacement,
    push_scope_upsert,
)
from app.services.tags import apply_tag_filter

router = APIRouter(tags=["dhcp"], dependencies=[Depends(require_resource_permission("dhcp_scope"))])

VALID_SYNC_MODES = {"disabled", "on_lease", "on_static_only", "ipam", "learned"}
# Fields on ScopeUpdate an explicit ``null`` may CLEAR (#475). Every other
# nullable column keeps its ``exclude_none`` behaviour — a stray null is dropped
# rather than applied — so a NOT-NULL column can't 500 on ``setattr(None)`` and a
# partial-body client can't silently wipe a column it didn't mean to touch.
NULLABLE_CLEARABLE_SCOPE_FIELDS = {
    "min_lease_time",
    "max_lease_time",
    # #637 — null means "inherit the group's lease-cache setting", so an
    # explicit null MUST reach the model to clear a previous override.
    "lease_cache_threshold",
    "lease_cache_max_age",
}
# DHCPv6 operating modes (issue #52). Only meaningful for ipv6 scopes.
VALID_V6_MODES = {"stateful", "stateless", "slaac"}


async def _group_has_windows(db: AsyncSession, group_id: Any) -> bool:
    """Whether ``group_id`` has a Windows DHCP member (#1480)."""
    if group_id is None:
        return False
    return bool(
        await db.scalar(
            select(DHCPServer.id)
            .where(DHCPServer.server_group_id == group_id, DHCPServer.driver == "windows_dhcp")
            .limit(1)
        )
    )


def normalize_dhcp_options(raw: Any, *, raw_codes: str = RAW_CODES_KEA) -> dict[str, Any]:
    """``normalize_options`` for an incoming payload: a repeated option is a 422 (#3614)."""
    try:
        return normalize_options(raw, raw_codes=raw_codes)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


async def validate_dhcp_options(
    db: AsyncSession,
    opts: dict[str, Any],
    *,
    group_id: Any,
    address_family: str = "ipv4",
    previous: dict[str, Any] | None = None,
) -> None:
    """422 naming the first option the group's servers cannot serve (#1228).

    Covers names and values; the FQDN checks #597 added live in the same
    validator now. Keys unchanged from ``previous`` are skipped, so an edit
    that round-trips a grandfathered option is not blocked by it.

    The raw option-code spelling is checked against ``group_id``'s drivers
    (#1296). Pass ``group_id`` only for options a Windows server renders:
    scope options, and option templates (applied to scopes). Pool and
    reservation overrides, client classes and device policies are rendered by
    Kea / FortiGate alone, so those callers pass ``None`` and get the Kea
    rule even on a group with Windows members.
    """
    # The drivers only matter to a changed raw-code key; skip the query for
    # the common all-named-options write.
    raw_codes = (
        await group_raw_codes(db, group_id) if changes_raw_code(opts, previous) else RAW_CODES_KEA
    )
    try:
        validate_options(
            opts, address_family=address_family, previous=previous, raw_codes=raw_codes
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


def _normalize_sync_mode(v: str | None) -> str:
    """Coerce a hostname→IPAM sync value to the canonical DB vocabulary
    (``disabled`` | ``on_static_only`` | ``on_lease``).

    The UI (and API) once used a separate ``none`` / ``ipam`` / ``learned``
    vocabulary that didn't round-trip: the response echoes the stored canonical
    value, which the old ``<select>`` couldn't render, so edits snapped back
    (#475). The UI now speaks the canonical vocabulary directly; these legacy
    values are still mapped in for backward-compatible API clients. Empty /
    missing defaults to ``on_lease`` (the model default).
    """
    if not v:  # None or ""
        return "on_lease"
    legacy = {"none": "disabled", "ipam": "on_static_only", "learned": "on_lease"}
    return legacy.get(v, v)


_SCOPE_DDNS_MOVED = (
    "DDNS is configured per subnet, not per scope: set it under IPAM -> the "
    "subnet's DDNS settings (inherited from its block or IP space). A scope's "
    "DDNS fields have no effect on Kea or on DNS (#2270)."
)


def _check_hostname_policy(v: str | None) -> str:
    """A scope's DDNS hostname policy is inert (#2270), so the only value
    accepted is the model default, ``client`` (blank means the same). Any other
    value is refused naming the field, rather than stored and ignored."""
    if v in (None, "", "client"):
        return "client"
    raise ValueError(f"ddns_hostname_policy has no effect on a scope. {_SCOPE_DDNS_MOVED}")


def _check_scope_ddns_enabled(v: bool | None) -> bool:
    if v:
        raise ValueError(f"ddns_enabled has no effect on a scope. {_SCOPE_DDNS_MOVED}")
    return False


# Fields the scope write models accept under two names, as
# ``(name ScopeResponse emits, alias also accepted, comparison normaliser)``.
# Both aliases are the underlying column name, which is why they are accepted
# and why a script reaches for them first: they are what the model, the DHCP
# services layer and docs/features/DHCP.md all call the field.
_SCOPE_FIELD_ALIASES: tuple[tuple[str, str, Callable[[Any], Any]], ...] = (
    ("enabled", "is_active", lambda v: v),
    ("hostname_sync_mode", "hostname_to_ipam_sync", _normalize_sync_mode),
)


def _assert_aliases_agree(values: dict[str, Any], fields_set: set[str]) -> None:
    """Refuse a body that sets one field twice, under both its names, and
    disagrees with itself (#774).

    ``ScopeResponse`` emits only one name of each pair, so the natural
    read-modify-write — GET, edit, PUT the whole representation back — produces
    a body carrying BOTH as soon as the caller reaches for the column name.
    Whichever name the handler happened to prefer then won, and for the active
    flag that was the stale one the GET supplied: "deactivate this scope"
    answering 200 while the scope kept handing out addresses.

    A precedence rule *could* be built — the response never emits the alias, so
    an ``is_active`` in a body is always a deliberate keystroke while an
    ``enabled`` may be GET residue. We refuse anyway: silently picking between
    two contradictory instructions is the wrong posture for the flag that
    decides whether a DHCP server hands out addresses, and the entire cost of
    this bug was that it was silent. A refusal names the problem where it
    happens. Sending exactly one name is unambiguous, is what every client in
    the repo already does, and still works untouched.

    Nothing counts as a disagreement unless both names carry a real value:
    ``null`` and ``""`` mean "not supplied", and values that normalise to the
    same thing — ``learned`` and ``on_lease`` — agree. ``False`` is a real
    value and is compared as one.

    The empty-string carve-out exists because ``create_scope`` resolves this
    pair with ``a or b``, so an empty ``hostname_sync_mode`` has always fallen
    through to the other name and must not start 422-ing. ``update_scope``
    branches on key presence instead, so there an empty string still wins and
    resolves to the default — pre-existing, and unreachable from the flow this
    guard is about, because ``ScopeResponse`` reads the field from a NOT-NULL
    column that only ever holds a canonical value, so a fetched body cannot
    carry an empty one.
    """

    def _unsupplied(value: Any) -> bool:
        return value is None or (isinstance(value, str) and not value)

    for public, alias, normalize in _SCOPE_FIELD_ALIASES:
        if public not in fields_set or alias not in fields_set:
            continue
        public_value, alias_value = values.get(public), values.get(alias)
        if _unsupplied(public_value) or _unsupplied(alias_value):
            continue
        if normalize(public_value) == normalize(alias_value):
            continue
        raise ValueError(
            f"{public!r} and {alias!r} are two names for the same field and this "
            f"request sets them to different values ({public}={public_value!r}, "
            f"{alias}={alias_value!r}). Send only one of them — {public!r} is the "
            f"name the scope endpoints return, so a read-modify-write should edit "
            f"that one."
        )


def _validate_relay_addresses(v: list[str] | None) -> list[str]:
    """Validate + de-dupe relay-agent IPs (issue #337).

    Each entry must parse as a bare IPv4/IPv6 address (no CIDR — Kea's
    ``relay.ip-addresses`` takes literal giaddr values). Order is
    preserved minus duplicates so the rendered config is stable.
    """
    if not v:
        return []
    out: list[str] = []
    seen: set[str] = set()
    for raw in v:
        addr = str(raw).strip()
        if not addr:
            continue
        try:
            normalized = str(parse_address(addr))
        except ValueError as exc:
            raise ValueError(f"invalid relay address: {addr!r}") from exc
        if normalized not in seen:
            seen.add(normalized)
            out.append(normalized)
    return out


def _validate_relay_family(addrs: list[str], address_family: str) -> None:
    """Reject relay addresses whose IP family doesn't match the scope's
    family. A v4 (subnet4) scope's giaddr relays must be IPv4 and a v6
    (subnet6) scope's relays IPv6 — a mismatch renders an invalid Kea
    subnet (issue #337). Format is already validated upstream; this only
    checks the family against the scope's subnet-derived address_family.
    """
    want_v6 = address_family == "ipv6"
    for raw in addrs or []:
        try:
            ip = ipaddress.ip_address(str(raw).strip())
        except ValueError:
            continue
        if (ip.version == 6) != want_v6:
            fam = "IPv6" if want_v6 else "IPv4"
            raise HTTPException(
                status_code=422,
                detail=(
                    f"relay address {raw!r} must be {fam} to match this " f"{address_family} scope"
                ),
            )


class WindowsPlacementIn(BaseModel):
    """Where a scope no Windows member holds goes, on a group with two or more
    Windows DHCP members (#1110) — ignored on any other group, and on a scope
    a member already holds. Give one of the two; see ``WindowsPlacement``."""

    #: Create it on this one Windows member only.
    server_id: uuid.UUID | None = None
    #: Create it on one side of this failover relationship and add it to the
    #: relationship, so Windows copies it to the partner.
    failover_relationship: str | None = Field(default=None, max_length=255)

    @model_validator(mode="after")
    def _one(self) -> WindowsPlacementIn:
        if self.server_id is not None and self.failover_relationship:
            raise ValueError("give server_id or failover_relationship, not both")
        return self


def _placement(value: WindowsPlacementIn | None) -> WindowsPlacement | None:
    if value is None:
        return None
    return WindowsPlacement(
        server_id=value.server_id, failover_relationship=value.failover_relationship
    )


class InitialPool(BaseModel):
    """The first dynamic pool, made with the scope in one request (#6758)."""

    name: str = "default"
    start_ip: str
    end_ip: str

    @field_validator("start_ip", "end_ip")
    @classmethod
    def _ip_literal(cls, v: str) -> str:
        try:
            ipaddress.ip_address(v.strip())
        except ValueError as exc:
            raise ValueError(f"{v!r} is not a valid IP address") from exc
        return v.strip()


class ScopeCreate(BaseModel):
    model_config = {"extra": "ignore"}

    group_id: uuid.UUID | None = None
    name: str = ""
    description: str = ""
    # Two names for one column — see ``_SCOPE_FIELD_ALIASES``. ``enabled`` is
    # the public one (it is what ``ScopeResponse`` emits) and ``is_active`` is
    # the accepted alias, kept because it is the column / model-attribute name
    # and therefore the one scripts reach for first. Sending both with
    # different values is refused rather than silently resolved (#774).
    is_active: bool = True
    enabled: bool | None = None
    lease_time: int = Field(default=86400, gt=0)
    min_lease_time: int | None = Field(default=None, gt=0)
    max_lease_time: int | None = Field(default=None, gt=0)
    # #637 — per-scope Kea lease-cache override; null = inherit the group.
    lease_cache_threshold: float | None = Field(default=None, ge=0.0, le=1.0)
    lease_cache_max_age: int | None = Field(default=None, ge=1)
    options: Any = None
    ddns_enabled: bool = False
    ddns_hostname_policy: str | None = "client"
    hostname_to_ipam_sync: str = "on_lease"
    hostname_sync_mode: str | None = None
    # When False, this scope's dynamic-pool lease mirrors are excluded from the
    # IPAM↔DNS drift check (ephemeral leases don't read as "out of sync").
    dns_track_dynamic_leases: bool = True
    # DHCPv6 operating mode (issue #52) — ignored for v4 scopes.
    v6_address_mode: str = "stateful"
    ra_managed_flag: bool = True
    ra_other_flag: bool = True
    # IPv6 Router Advertisement management (issue #524) — v6 scopes only.
    ra_enabled: bool = False
    ra_mo_override: bool = False
    ra_router_lifetime: int = 1800
    ra_max_interval: int = 600
    ra_prefix_valid_lifetime: int = 86400
    ra_prefix_preferred_lifetime: int = 14400
    ra_prefix_on_link: bool = True
    ra_prefix_autonomous: bool = True
    ra_interface: str = ""
    # Relay-agent (giaddr) IPs (issue #337) — see DHCPScope.relay_addresses.
    relay_addresses: list[str] = Field(default_factory=list)
    tags: dict[str, Any] = Field(default_factory=dict)
    # #2705 — the create dialog offers a PXE profile; before this the field
    # was dropped (``extra: ignore``) and the scope came back without it.
    pxe_profile_id: uuid.UUID | None = None
    # #1110 — see ``WindowsPlacementIn``. Only consulted when no Windows
    # member holds the scope yet; an existing one stays where it is held.
    windows_placement: WindowsPlacementIn | None = None
    # #6758 — the scope's first pool, stored in the same transaction.
    initial_pool: InitialPool | None = None

    @model_validator(mode="after")
    def _field_aliases(self) -> ScopeCreate:
        _assert_aliases_agree(
            {
                "enabled": self.enabled,
                "is_active": self.is_active,
                "hostname_sync_mode": self.hostname_sync_mode,
                "hostname_to_ipam_sync": self.hostname_to_ipam_sync,
            },
            self.model_fields_set,
        )
        return self

    @field_validator("relay_addresses")
    @classmethod
    def _relay(cls, v: list[str] | None) -> list[str]:
        return _validate_relay_addresses(v)

    @field_validator("ddns_hostname_policy")
    @classmethod
    def _h(cls, v: str | None) -> str | None:
        return _check_hostname_policy(v)

    @field_validator("ddns_enabled")
    @classmethod
    def _ddns(cls, v: bool) -> bool:
        return _check_scope_ddns_enabled(v)

    @field_validator("ra_interface")
    @classmethod
    def _ra_iface(cls, v: str) -> str:
        v = (v or "").strip()
        return validate_ra_interface(v) if v else ""

    @field_validator("v6_address_mode")
    @classmethod
    def _v6mode(cls, v: str | None) -> str:
        if v in (None, ""):
            return "stateful"
        if v not in VALID_V6_MODES:
            raise ValueError(f"v6_address_mode must be one of {sorted(VALID_V6_MODES)}")
        return v


class ScopeUpdate(BaseModel):
    model_config = {"extra": "ignore"}

    # #2479 — a scope does not move between groups here. Accepted so a body
    # that names a DIFFERENT group is refused (422) instead of ignored (the
    # old ``extra: ignore`` answered 200 and kept the stored group).
    group_id: uuid.UUID | None = None
    name: str | None = None
    description: str | None = None
    # See ScopeCreate: ``enabled`` is the public name, ``is_active`` the
    # accepted alias for the same column, and a body that sets both to
    # different values is refused instead of silently resolved (#774).
    is_active: bool | None = None
    enabled: bool | None = None
    lease_time: int | None = Field(default=None, gt=0)
    min_lease_time: int | None = Field(default=None, gt=0)
    max_lease_time: int | None = Field(default=None, gt=0)
    lease_cache_threshold: float | None = Field(default=None, ge=0.0, le=1.0)
    lease_cache_max_age: int | None = Field(default=None, ge=1)
    options: Any = None
    ddns_enabled: bool | None = None
    ddns_hostname_policy: str | None = None
    # The second dual-named field (#774): ``hostname_sync_mode`` is what
    # ``ScopeResponse`` emits, ``hostname_to_ipam_sync`` is the column name.
    hostname_to_ipam_sync: str | None = None
    hostname_sync_mode: str | None = None
    dns_track_dynamic_leases: bool | None = None
    # PXE / iPXE profile binding (issue #51). Pass the UUID of a
    # ``DHCPPXEProfile`` in this scope's group to enable PXE; pass
    # null to detach. The bound profile's matches render as Kea
    # client-classes on the next bundle push.
    pxe_profile_id: uuid.UUID | None = None
    # Distinguish "set to null" from "field not present" — Pydantic
    # treats null + missing identically by default. We need this to
    # support detaching a previously-bound profile.
    clear_pxe_profile: bool | None = None
    # DHCPv6 operating mode (issue #52) — ignored for v4 scopes.
    v6_address_mode: str | None = None
    ra_managed_flag: bool | None = None
    ra_other_flag: bool | None = None
    # IPv6 Router Advertisement management (issue #524) — v6 scopes only.
    ra_enabled: bool | None = None
    ra_mo_override: bool | None = None
    ra_router_lifetime: int | None = None
    ra_max_interval: int | None = None
    ra_prefix_valid_lifetime: int | None = None
    ra_prefix_preferred_lifetime: int | None = None
    ra_prefix_on_link: bool | None = None
    ra_prefix_autonomous: bool | None = None
    ra_interface: str | None = None
    # Relay-agent (giaddr) IPs (issue #337). Pass a list to replace the
    # scope's relay set (empty list clears it); omit to leave unchanged.
    relay_addresses: list[str] | None = None
    tags: dict[str, Any] | None = None
    # #1110 — only read when no Windows member of the group holds the scope
    # (restored from Trash, or deleted on Windows): where to put it back.
    windows_placement: WindowsPlacementIn | None = None

    @model_validator(mode="after")
    def _field_aliases(self) -> ScopeUpdate:
        _assert_aliases_agree(
            {
                "enabled": self.enabled,
                "is_active": self.is_active,
                "hostname_sync_mode": self.hostname_sync_mode,
                "hostname_to_ipam_sync": self.hostname_to_ipam_sync,
            },
            self.model_fields_set,
        )
        return self

    @field_validator("ra_interface")
    @classmethod
    def _ra_iface(cls, v: str | None) -> str | None:
        if v is None:
            return None
        v = v.strip()
        return validate_ra_interface(v) if v else ""

    @field_validator("v6_address_mode")
    @classmethod
    def _v6mode(cls, v: str | None) -> str | None:
        if v in (None, ""):
            return None
        if v not in VALID_V6_MODES:
            raise ValueError(f"v6_address_mode must be one of {sorted(VALID_V6_MODES)}")
        return v

    @field_validator("relay_addresses")
    @classmethod
    def _relay(cls, v: list[str] | None) -> list[str] | None:
        if v is None:
            return None
        return _validate_relay_addresses(v)


class ScopeResponse(BaseModel):
    id: uuid.UUID
    group_id: uuid.UUID
    subnet_id: uuid.UUID
    enabled: bool
    name: str = ""
    description: str = ""
    lease_time: int
    min_lease_time: int | None
    max_lease_time: int | None
    lease_cache_threshold: float | None
    lease_cache_max_age: int | None
    options: list[dict[str, Any]]
    ddns_enabled: bool
    ddns_hostname_policy: str | None
    # #784 — there is deliberately NO ``ddns_domain_override`` here. The
    # field used to be declared and hardcoded to ``None``: no column backed
    # it, neither ScopeCreate nor ScopeUpdate accepted it, and the scope form
    # sent it on every save, so an operator typed a domain, got a 200, and
    # read back null. The DDNS domain lives on the IPAM chain, where it
    # actually works: ``services/dns/ddns.resolve_effective_ddns`` resolves
    # it most-specific-first — the subnet, then up through its blocks, then
    # the IP space. A scope maps 1:1 to a subnet, so putting a second copy
    # here would be a second source of truth for one setting.
    hostname_sync_mode: str
    dns_track_dynamic_leases: bool = True
    address_family: str = "ipv4"
    v6_address_mode: str = "stateful"
    ra_managed_flag: bool = True
    ra_other_flag: bool = True
    ra_enabled: bool = False
    ra_mo_override: bool = False
    ra_router_lifetime: int = 1800
    ra_max_interval: int = 600
    ra_prefix_valid_lifetime: int = 86400
    ra_prefix_preferred_lifetime: int = 14400
    ra_prefix_on_link: bool = True
    ra_prefix_autonomous: bool = True
    ra_interface: str = ""
    relay_addresses: list[str] = Field(default_factory=list)
    # PXE / iPXE profile binding (issue #51). Echoed so the scope edit
    # form can pre-select the bound profile — without it the picker always
    # reset to "(none)" and a save silently detached the profile (#583).
    pxe_profile_id: uuid.UUID | None = None
    last_pushed_at: datetime | None
    # #7442 — set by create / update: what a Windows server did not take.
    warnings: list[str] = Field(default_factory=list)
    tags: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime
    modified_at: datetime
    # Set by a create with ``initial_pool`` only: IPAM addresses already in
    # use inside that pool's range.
    initial_pool_existing_ips: list[dict[str, str]] | None = None


def _scope_to_response(scope: DHCPScope) -> ScopeResponse:
    raw = scope.options or {}
    opts: list[dict[str, Any]] = []
    if isinstance(raw, dict):
        for name, val in raw.items():
            # Legacy aliases (#583) resolve to their code so the field
            # populates on edit, and a raw ``code:43`` / ``opt-43`` reads back
            # under its own number rather than "0" (#1228).
            code = option_key_code(name) or 0
            opts.append({"code": code, "name": name, "value": val})
    elif isinstance(raw, list):
        opts = list(raw)
    return ScopeResponse(
        id=scope.id,
        group_id=scope.group_id,
        subnet_id=scope.subnet_id,
        enabled=scope.is_active,
        name=scope.name or "",
        description=scope.description or "",
        lease_time=scope.lease_time,
        min_lease_time=scope.min_lease_time,
        max_lease_time=scope.max_lease_time,
        lease_cache_threshold=scope.lease_cache_threshold,
        lease_cache_max_age=scope.lease_cache_max_age,
        options=opts,
        ddns_enabled=scope.ddns_enabled,
        ddns_hostname_policy=scope.ddns_hostname_policy,
        hostname_sync_mode=scope.hostname_to_ipam_sync,
        dns_track_dynamic_leases=getattr(scope, "dns_track_dynamic_leases", True),
        address_family=getattr(scope, "address_family", "ipv4") or "ipv4",
        v6_address_mode=getattr(scope, "v6_address_mode", "stateful") or "stateful",
        ra_managed_flag=getattr(scope, "ra_managed_flag", True),
        ra_other_flag=getattr(scope, "ra_other_flag", True),
        ra_enabled=getattr(scope, "ra_enabled", False),
        ra_mo_override=getattr(scope, "ra_mo_override", False),
        ra_router_lifetime=getattr(scope, "ra_router_lifetime", 1800),
        ra_max_interval=getattr(scope, "ra_max_interval", 600),
        ra_prefix_valid_lifetime=getattr(scope, "ra_prefix_valid_lifetime", 86400),
        ra_prefix_preferred_lifetime=getattr(scope, "ra_prefix_preferred_lifetime", 14400),
        ra_prefix_on_link=getattr(scope, "ra_prefix_on_link", True),
        ra_prefix_autonomous=getattr(scope, "ra_prefix_autonomous", True),
        ra_interface=getattr(scope, "ra_interface", "") or "",
        relay_addresses=list(getattr(scope, "relay_addresses", None) or []),
        pxe_profile_id=scope.pxe_profile_id,
        last_pushed_at=scope.last_pushed_at,
        tags=scope.tags or {},
        created_at=scope.created_at,
        modified_at=scope.modified_at,
    )


@router.get("/subnets/{subnet_id}/dhcp-scopes", response_model=list[ScopeResponse])
async def list_scopes_for_subnet(
    subnet_id: uuid.UUID,
    db: DB,
    _: CurrentUser,
    tag: list[str] = Query(default_factory=list),
) -> list[ScopeResponse]:
    stmt = select(DHCPScope).where(DHCPScope.subnet_id == subnet_id)
    stmt = apply_tag_filter(stmt, DHCPScope.tags, tag)
    res = await db.execute(stmt)
    return [_scope_to_response(s) for s in res.unique().scalars().all()]


@router.get("/server-groups/{group_id}/scopes", response_model=list[ScopeResponse])
async def list_scopes_for_group(
    group_id: uuid.UUID,
    db: DB,
    _: CurrentUser,
    tag: list[str] = Query(default_factory=list),
) -> list[ScopeResponse]:
    stmt = select(DHCPScope).where(DHCPScope.group_id == group_id)
    stmt = apply_tag_filter(stmt, DHCPScope.tags, tag)
    res = await db.execute(stmt)
    return [_scope_to_response(s) for s in res.unique().scalars().all()]


async def _assert_no_overlapping_group_cidr(
    db: DB,
    group_id: uuid.UUID,
    subnet: Subnet,
    *,
    exclude_scope_id: uuid.UUID | None = None,
    restoring: bool = False,
) -> None:
    """Refuse a scope whose subnet CIDR overlaps another ACTIVE scope's subnet
    in the same group (#844).

    IPAM deliberately allows the same CIDR in different IP spaces (VRF
    semantics), but a Kea server renders one ``subnet4``/``subnet6`` entry per
    scope and rejects the entire config at load on a duplicate prefix — so two
    overlapping-space subnets converging on one group takes DHCP down for
    every scope on that group. Same failure class as the out-of-CIDR
    reservation guard (#619): refuse at the API instead of shipping a config
    the daemon will refuse. Overlap within one space is already impossible
    (IPAM validates), so a hit here means two IP spaces — the fix is a
    separate DHCP server group per overlapping space. The Trash's Restore
    cannot follow that advice (it takes no group, and a scope cannot move to
    another group), so ``restoring=True`` words the refusal with what the
    operator can do there instead (#4363): name the live scope and say to
    deactivate or delete it first.

    The question itself is ``find_overlapping_active_scopes``, which Resize and
    Merge ask too (#7270).
    """
    hits = await find_overlapping_active_scopes(
        db,
        group_id,
        str(subnet.network),
        exclude_subnet_ids=[subnet.id],
        exclude_scope_id=exclude_scope_id,
    )
    row = hits[0] if hits else None
    if row and restoring:
        # Not .capitalize(): it lower-cases the rest, scope name included.
        live = f"Scope '{row.scope_name}'" if row.scope_name else "A scope"
        space = f" (IP space '{row.space_name}')" if row.space_name else " (another IP space)"
        raise HTTPException(
            status_code=409,
            detail=(
                f"{live}{space} in this DHCP server group now holds "
                f"{row.network}, which overlaps {subnet.network}; two scopes on one "
                f"prefix would make the server reject the whole config (#844). "
                f"Deactivate or delete that scope, then restore this one."
            ),
        )
    if row:
        raise HTTPException(
            status_code=409,
            detail=(
                f"An active scope in this DHCP server group already covers "
                f"{row.network}, which overlaps {subnet.network} (another IP "
                f"space). Duplicate or overlapping prefixes on one Kea "
                f"server reject the whole config at load, taking down DHCP "
                f"for every scope in the group — use a separate DHCP server "
                f"group per overlapping IP space (#844)."
            ),
        )


@router.post(
    "/subnets/{subnet_id}/dhcp-scopes",
    response_model=ScopeResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_scope(
    subnet_id: uuid.UUID,
    body: ScopeCreate,
    db: DB,
    user: CurrentUser,
    adopt_existing: bool = False,
) -> ScopeResponse:
    """Create a scope, with its first pool when ``initial_pool`` is given.
    Both are stored or neither is (#6758).

    ``adopt_existing`` (cloud/FortiGate members only, #865) opts in to
    overwriting a pre-existing provider DHCP object SpatiumDDI never created;
    without it the pre-commit push 409s (``X-Adoption-Required``) and the
    create rolls back, so the UI can offer an adopt-and-retry.
    """
    subnet = await db.get(Subnet, subnet_id)
    if subnet is None:
        raise HTTPException(status_code=404, detail="Subnet not found")

    # Group is required. If only one group exists and none was specified,
    # bind to it automatically; otherwise 422.
    group_id = body.group_id
    if group_id is None:
        all_groups = (await db.execute(select(DHCPServerGroup))).scalars().all()
        if len(all_groups) == 1:
            group_id = all_groups[0].id
        else:
            raise HTTPException(
                status_code=422,
                detail="group_id is required when more than one DHCP server group exists",
            )
    grp = await db.get(DHCPServerGroup, group_id)
    if grp is None:
        raise HTTPException(status_code=404, detail="DHCP server group not found")

    existing = await db.execute(
        select(DHCPScope).where(DHCPScope.group_id == group_id, DHCPScope.subnet_id == subnet_id)
    )
    if existing.unique().scalar_one_or_none():
        raise HTTPException(
            status_code=409,
            detail="A scope for this group+subnet already exists",
        )

    sync_mode = _normalize_sync_mode(body.hostname_sync_mode or body.hostname_to_ipam_sync)
    # #844 — only an ACTIVE scope reaches the rendered config, so an inactive
    # create is allowed and the guard re-fires on activation (update_scope).
    _will_be_active = body.enabled if body.enabled is not None else body.is_active
    if _will_be_active:
        await _assert_no_overlapping_group_cidr(db, group_id, subnet)
    if sync_mode not in VALID_SYNC_MODES - {"ipam", "learned"}:
        raise HTTPException(status_code=422, detail=f"invalid hostname sync mode: {sync_mode}")
    # Same alias resolution as update: ``enabled`` wins when supplied, and
    # ``ScopeCreate`` has already refused a body where the two disagree (#774).
    is_active = body.enabled if body.enabled is not None else body.is_active
    try:
        _net = ipaddress.ip_network(str(subnet.network), strict=False)
        address_family = "ipv6" if isinstance(_net, ipaddress.IPv6Network) else "ipv4"
    except ValueError:
        address_family = "ipv4"
    _validate_relay_family(body.relay_addresses, address_family)
    if address_family == "ipv6" and await _group_has_windows(db, group_id):
        # #1480 — the Windows write path speaks DHCPv4 only (Add-/Set-
        # DhcpServerv4Scope, Set-DhcpServerv4OptionValue), so a v6 scope on a
        # group with a Windows member would be handed to v4 cmdlets: a 502,
        # or a scope that exists here and on no Windows server.
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=(
                "This group has a Windows DHCP server, and SpatiumDDI manages Windows "
                "DHCP over DHCPv4 only. Put DHCPv6 scopes in a group without Windows "
                "members."
            ),
        )
    _validate_lease_times(body.lease_time, body.min_lease_time, body.max_lease_time)
    if problem := cache_threshold_problem(body.lease_cache_threshold):
        raise HTTPException(status_code=422, detail=problem)
    pool_body = body.initial_pool
    if pool_body is not None:
        # The pool API's own rules, before anything is written.
        from app.api.v1.dhcp.pools import _check_range_in_subnet  # noqa: PLC0415

        if not user_has_permission(user, "write", "dhcp_pool"):
            raise HTTPException(status_code=403, detail="Permission denied: write on dhcp_pool")
        await _check_range_in_subnet(
            db, DHCPScope(subnet_id=subnet_id), pool_body.start_ip, pool_body.end_ip
        )
    _create_options = normalize_dhcp_options(
        body.options, raw_codes=await group_raw_codes(db, group_id)
    )
    await validate_dhcp_options(
        db, _create_options, group_id=group_id, address_family=address_family
    )
    if body.pxe_profile_id is not None:
        # Same group rule as update_scope (#2650).
        _pxe = await db.get(DHCPPXEProfile, body.pxe_profile_id)
        if _pxe is None or _pxe.group_id != group_id:
            raise HTTPException(
                status_code=422,
                detail="PXE profile does not exist in this scope's server group",
            )
    scope = DHCPScope(
        subnet_id=subnet_id,
        group_id=group_id,
        pxe_profile_id=body.pxe_profile_id,
        name=(body.name or "").strip(),
        description=(body.description or "").strip(),
        is_active=is_active,
        lease_time=body.lease_time,
        min_lease_time=body.min_lease_time,
        max_lease_time=body.max_lease_time,
        lease_cache_threshold=body.lease_cache_threshold,
        lease_cache_max_age=body.lease_cache_max_age,
        options=_create_options,
        ddns_enabled=body.ddns_enabled,
        ddns_hostname_policy=body.ddns_hostname_policy or "client",
        hostname_to_ipam_sync=sync_mode,
        dns_track_dynamic_leases=body.dns_track_dynamic_leases,
        address_family=address_family,
        v6_address_mode=body.v6_address_mode,
        ra_managed_flag=body.ra_managed_flag,
        ra_other_flag=body.ra_other_flag,
        ra_enabled=body.ra_enabled,
        ra_mo_override=body.ra_mo_override,
        ra_router_lifetime=body.ra_router_lifetime,
        ra_max_interval=body.ra_max_interval,
        ra_prefix_valid_lifetime=body.ra_prefix_valid_lifetime,
        ra_prefix_preferred_lifetime=body.ra_prefix_preferred_lifetime,
        ra_prefix_on_link=body.ra_prefix_on_link,
        ra_prefix_autonomous=body.ra_prefix_autonomous,
        ra_interface=body.ra_interface,
        relay_addresses=body.relay_addresses,
        tags=body.tags,
    )
    db.add(scope)
    # The pre-check above can't see a soft-deleted scope, and even for
    # live rows a concurrent create can race it, so translate a
    # (group, subnet) unique-violation into a clean 409 (#474). Any other
    # integrity failure (FK / NOT NULL / CHECK) is unexpected — roll back
    # and let it surface as a 500 rather than masking it as a conflict.
    try:
        await db.flush()
    except IntegrityError as exc:
        await db.rollback()
        if "uq_dhcp_scope_group_kea_subnet_id" in str(exc.orig):
            # #6867 — two creates picked one Kea subnet id at once.
            raise HTTPException(
                status_code=409,
                detail="Another scope was being created in this group. Try again.",
            ) from exc
        if "uq_dhcp_scope_group_subnet" not in str(exc.orig):
            raise
        raise HTTPException(
            status_code=409,
            detail="A scope for this group+subnet already exists",
        ) from exc
    pool: DHCPPool | None = None
    if pool_body is not None:
        pool = DHCPPool(scope_id=scope.id, pool_type="dynamic", **pool_body.model_dump())
        db.add(pool)
        await db.flush()
    # Push to every Windows DHCP member of the group BEFORE commit so a
    # WinRM failure rolls the DB row back.
    notes: list[str] = []
    await push_scope_upsert(
        db,
        scope,
        adopt_existing=adopt_existing,
        warnings=notes,
        placement=_placement(body.windows_placement),
    )
    collect_wake(dhcp_group_channel(group_id))
    write_audit(
        db,
        user=user,
        action="create",
        resource_type="dhcp_scope",
        resource_id=str(scope.id),
        resource_display=f"{grp.name}:{subnet.network}",
        new_value=body.model_dump(mode="json"),
    )
    if pool is not None and pool_body is not None:
        write_audit(
            db,
            user=user,
            action="create",
            resource_type="dhcp_pool",
            resource_id=str(pool.id),
            resource_display=f"{pool_body.start_ip}-{pool_body.end_ip}",
            new_value=pool_body.model_dump(mode="json"),
        )
    await db.commit()
    await db.refresh(scope)
    response = _scope_to_response(scope)
    response.warnings = notes
    if pool_body is not None:
        from app.api.v1.dhcp.pools import _existing_ips_in_range  # noqa: PLC0415

        response.initial_pool_existing_ips = (
            await _existing_ips_in_range(db, subnet_id, pool_body.start_ip, pool_body.end_ip)
            or None
        )
    return response


@router.get("/scopes/{scope_id}", response_model=ScopeResponse)
async def get_scope(scope_id: uuid.UUID, db: DB, _: CurrentUser) -> ScopeResponse:
    scope = await db.get(DHCPScope, scope_id)
    if scope is None:
        raise HTTPException(status_code=404, detail="Scope not found")
    return _scope_to_response(scope)


@router.get("/scopes/{scope_id}/failover", response_model=ScopeServingResponse)
async def get_scope_failover(scope_id: uuid.UUID, db: DB, _: CurrentUser) -> ScopeServingResponse:
    """How the Windows DHCP members of the scope's group serve it (#1110).

    One row per Windows member — does it hold the scope, is it active there,
    which failover relationship covers it, does its configuration match the
    member whose view is imported — plus a verdict: ``single_server``,
    ``failover``, ``split_scope``, ``uncoordinated`` (two servers can hand out
    the same address), and so on. From the topology poll's observations, not
    a live read. ``no_windows_members`` for a group without Windows members.
    """
    scope = await db.get(DHCPScope, scope_id)
    if scope is None:
        raise HTTPException(status_code=404, detail="Scope not found")
    return ScopeServingResponse.model_validate(await scope_serving_report(db, scope))


def _validate_lease_times(lease: int, min_lease: int | None, max_lease: int | None) -> None:
    """422 unless ``min <= lease <= max`` (a null min / max is unset).

    Kea refuses the WHOLE config for an out-of-order set, which stops every
    scope in the group converging, so it has to be refused at save (#2499).
    """
    if min_lease is not None and min_lease > lease:
        raise HTTPException(
            status_code=422,
            detail=f"min_lease_time ({min_lease}) must not exceed lease_time ({lease})",
        )
    if max_lease is not None and lease > max_lease:
        raise HTTPException(
            status_code=422,
            detail=f"lease_time ({lease}) must not exceed max_lease_time ({max_lease})",
        )
    if min_lease is not None and max_lease is not None and min_lease > max_lease:
        raise HTTPException(
            status_code=422,
            detail=f"min_lease_time ({min_lease}) must not exceed max_lease_time ({max_lease})",
        )


@router.put("/scopes/{scope_id}", response_model=ScopeResponse)
async def update_scope(
    scope_id: uuid.UUID,
    body: ScopeUpdate,
    db: DB,
    user: CurrentUser,
    adopt_existing: bool = False,
) -> ScopeResponse:
    # ``adopt_existing``: same opt-in as create (#865) — an edit of a scope
    # whose interface carries a foreign provider object hits the same
    # adoption guard on the pre-commit push.
    scope = await db.get(DHCPScope, scope_id)
    if scope is None:
        raise HTTPException(status_code=404, detail="Scope not found")
    if body.group_id is not None and body.group_id != scope.group_id:
        raise HTTPException(
            status_code=422,
            detail="A scope cannot be moved to another DHCP server group; "
            "delete it and create it in the target group",
        )
    # ``exclude_unset`` (not ``exclude_none``) so an explicit null can clear a
    # nullable column (e.g. resetting min_lease_time / max_lease_time to empty),
    # while a field the client didn't send stays untouched (#475). But keep a
    # null only for the fields we explicitly allow to clear — otherwise an
    # explicit null on a NOT-NULL column (name / description / is_active) would
    # 500 on commit, and a null a partial-body client sent for an unmanaged
    # nullable column would silently wipe it (both were dropped under
    # ``exclude_none``).
    changes = {
        k: v
        for k, v in body.model_dump(exclude_unset=True).items()
        if v is not None or k in NULLABLE_CLEARABLE_SCOPE_FIELDS
    }
    # ``enabled`` is the public alias for the ``is_active`` column. Safe to let
    # it win unconditionally now: ``ScopeUpdate`` refuses a body that sets both
    # to different values, so this can no longer overwrite a deliberate
    # ``is_active`` with the stale ``enabled`` a GET supplied (#774).
    if "enabled" in changes:
        changes["is_active"] = changes.pop("enabled")
    changes.pop("group_id", None)  # #2479 — equal to the stored group (checked above)
    # #2499 — judge the MERGED lease triple (stored row under the patch), so a
    # PUT that only sets max_lease_time cannot break an existing scope.
    if {"lease_time", "min_lease_time", "max_lease_time"} & changes.keys():
        _validate_lease_times(
            changes.get("lease_time", scope.lease_time),
            changes.get("min_lease_time", scope.min_lease_time),
            changes.get("max_lease_time", scope.max_lease_time),
        )
    # #6543 — only a change: the edit dialog sends a stored 1 back on every Save.
    if changes.get("lease_cache_threshold") != scope.lease_cache_threshold and (
        problem := cache_threshold_problem(changes.get("lease_cache_threshold"))
    ):
        raise HTTPException(status_code=422, detail=problem)
    # Same alias resolution, same guarantee: the write model refuses a body
    # where the two names disagree, so preferring one can no longer shadow a
    # deliberate edit to the other (#774).
    if "hostname_sync_mode" in changes:
        changes["hostname_to_ipam_sync"] = _normalize_sync_mode(changes.pop("hostname_sync_mode"))
    elif "hostname_to_ipam_sync" in changes:
        changes["hostname_to_ipam_sync"] = _normalize_sync_mode(changes["hostname_to_ipam_sync"])
    # Validate the resolved sync mode with the same guard as create (#475).
    if "hostname_to_ipam_sync" in changes and changes[
        "hostname_to_ipam_sync"
    ] not in VALID_SYNC_MODES - {"ipam", "learned"}:
        raise HTTPException(
            status_code=422,
            detail=f"invalid hostname sync mode: {changes['hostname_to_ipam_sync']}",
        )
    # #2270 — a scope's DDNS fields are inert (DDNS is subnet-level), so a
    # CHANGE to either is refused with a 422 naming it. Only a change: the
    # dialog of an older client sends the stored values back on every save, and
    # a scope created before this check may hold ``ddns_enabled=true``.
    try:
        if "ddns_enabled" in changes and changes["ddns_enabled"] != scope.ddns_enabled:
            _check_scope_ddns_enabled(changes["ddns_enabled"])
        if (
            "ddns_hostname_policy" in changes
            and changes["ddns_hostname_policy"] != scope.ddns_hostname_policy
        ):
            changes["ddns_hostname_policy"] = _check_hostname_policy(
                changes["ddns_hostname_policy"]
            )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if "options" in changes:
        normalized = normalize_dhcp_options(
            changes["options"], raw_codes=await group_raw_codes(db, scope.group_id)
        )
        # Validate only options that CHANGED from the stored value (#597
        # review, #1228) — the scope form round-trips the full options dict,
        # so re-validating an unchanged grandfathered value would block an
        # unrelated edit.
        await validate_dhcp_options(
            db,
            normalized,
            group_id=scope.group_id,
            address_family=scope.address_family or "ipv4",
            previous=scope.options or {},
        )
        changes["options"] = normalized
    # ``clear_pxe_profile=True`` is the explicit detach signal — Pydantic
    # collapses missing + null on ``pxe_profile_id`` so we need a
    # second boolean field to disambiguate. Apply detach first; a
    # later ``pxe_profile_id`` set in the same call (operator
    # detaches one profile and binds another) still wins.
    # The audit's before-image, taken ahead of the detach below (which writes
    # the row directly) so a detach is named as a ``pxe_profile_id`` change.
    before = snapshot(scope, [*changes, "pxe_profile_id"])
    _clear_pxe = bool(changes.pop("clear_pxe_profile", False))
    if scope.pxe_profile_id is not None and (
        _clear_pxe or changes.get("pxe_profile_id") not in (None, scope.pxe_profile_id)
    ):
        # #3388 — the profile's classes are evaluated only in the scopes bound
        # to it (#2731), so this scope's pools naming one would match no client.
        _old = await db.get(DHCPPXEProfile, scope.pxe_profile_id)
        if _old is not None:
            await refuse_if_pxe_pools_lose_class(
                db, _old, "unbind this PXE profile from the scope", scope_id=scope.id
            )
    if _clear_pxe:
        scope.pxe_profile_id = None
    if changes.get("pxe_profile_id") is not None:
        # #2650 — profiles are group-scoped; binding one from another group
        # would render that group's boot server into this group's agents.
        _pxe = await db.get(DHCPPXEProfile, changes["pxe_profile_id"])
        if _pxe is None or _pxe.group_id != scope.group_id:
            raise HTTPException(
                status_code=422,
                detail="PXE profile does not exist in this scope's server group",
            )
    if "relay_addresses" in changes:
        # Family must match the scope's (subnet-derived) address_family;
        # address_family itself is immutable on update (#337).
        _validate_relay_family(changes["relay_addresses"], scope.address_family or "ipv4")
    # #844 — activation is the other door into the rendered config: a scope
    # created inactive (or deactivated to dodge the create-time guard) must
    # pass the same overlapping-CIDR check before it starts rendering.
    if changes.get("is_active") is False and scope.is_active:
        # #3388 — a phone class renders only while its profile is attached to
        # an active scope; another scope's pool may still name it.
        await refuse_scope_removal_orphaning_classes(db, scope, "deactivate this scope")
    if changes.get("is_active") is True and not scope.is_active:
        # #4367 — activation brings the scope's pools back into the rendered
        # config with their class restriction; a class that stopped rendering
        # while the scope was inactive (profile / policy disabled) would leave
        # a pool that matches no client. Same rule as the pool API and Restore.
        from app.api.v1.dhcp.pools import scope_activation_class_problems  # noqa: PLC0415

        _problems = await scope_activation_class_problems(db, scope)
        if _problems:
            raise HTTPException(
                status_code=409, detail=f"Cannot activate this scope: {_problems[0]}"
            )
        subnet = await db.get(Subnet, scope.subnet_id)
        if subnet is not None:
            await _assert_no_overlapping_group_cidr(
                db, scope.group_id, subnet, exclude_scope_id=scope.id
            )
    placement_in = body.windows_placement
    changes.pop("windows_placement", None)
    for k, v in changes.items():
        setattr(scope, k, v)
    await db.flush()
    notes: list[str] = []
    await push_scope_upsert(
        db,
        scope,
        adopt_existing=adopt_existing,
        warnings=notes,
        placement=_placement(placement_in),
    )
    collect_wake(dhcp_group_channel(scope.group_id))
    write_audit(
        db,
        user=user,
        action="update",
        resource_type="dhcp_scope",
        resource_id=str(scope.id),
        resource_display=str(scope.id),
        changed_fields=changed_keys(
            before,
            {**changes, "pxe_profile_id": scope.pxe_profile_id},
            unordered={"relay_addresses"},
        ),
        new_value=body.model_dump(mode="json", exclude_none=True),
    )
    # #6340 — read back before the commit: it frees the row for a delete.
    await db.flush()
    await db.refresh(scope)
    await db.commit()
    resp = _scope_to_response(scope)
    resp.warnings = notes
    return resp


class ScopeDeletePreview(BaseModel):
    # DNS aliases of the addresses the scope's reservations hold (#6135).
    alias_count: int


@router.get("/scopes/{scope_id}/delete-preview", response_model=ScopeDeletePreview)
async def preview_delete_scope(scope_id: uuid.UUID, db: DB, _: CurrentUser) -> ScopeDeletePreview:
    if await db.get(DHCPScope, scope_id) is None:
        raise HTTPException(status_code=404, detail="Scope not found")
    return ScopeDeletePreview(alias_count=await scope_alias_count(db, [scope_id]))


@router.delete("/scopes/{scope_id}", status_code=status.HTTP_204_NO_CONTENT, response_model=None)
async def delete_scope(
    scope_id: uuid.UUID,
    db: DB,
    user: CurrentUser,
    request: Request,
    permanent: bool = False,
) -> Any:
    """Delete a DHCP scope.

    Default soft-delete stamps the scope — plus its pools and reservations,
    which are cascade children (#617) — with a fresh batch UUID, so the whole
    set restores together from /admin/trash.

    Soft-delete means *stop serving immediately*, on every backend. The scope
    drops out of the rendered ConfigBundle at once (the global ``deleted_at IS
    NULL`` filter hides it) and ``collect_wake`` pushes agents to re-poll, so
    Kea members converge within seconds; the Windows write-through fires on this
    path too, so agentless members converge as well (#616). The purge sweep
    later hard-deletes the rows; it is not what makes the config change.

    Two-person approval (#62): when the ``governance.approvals`` module is on
    and a ``delete:dhcp_scope`` policy matches, returns ``202`` with a pending
    change-request; otherwise executes inline via ``operation.apply`` exactly
    as before. Gated on ``delete`` on ``dhcp_scope`` by the router (#1861);
    ``?permanent=true`` stays superadmin-only, as on the IPAM deletes.
    """
    if permanent:
        # Refused before a change request could be queued for it.
        ensure_superadmin(user)
    op = get_operation("delete_scope")
    assert op is not None  # registered at import
    args = DeleteScopeArgs(scope_id=scope_id, permanent=permanent)
    pending = await gate_or_execute(db, user, request, operation=op, args=args)
    if pending is not None:
        return JSONResponse(status_code=status.HTTP_202_ACCEPTED, content=pending.as_dict())
    await op.apply(db, user, args)
    return None
