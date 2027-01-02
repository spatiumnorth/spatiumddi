"""DNS Blocking List (RPZ) API.

Manages:
  - /blocklists                    (CRUD)
  - /blocklists/{id}/entries       (CRUD + bulk-add)
  - /blocklists/{id}/exceptions    (CRUD)
  - /blocklists/{id}/refresh       (enqueue feed sync)
  - /blocklists/{id}/assignments   (attach to views / server groups)
  - /blocklists/effective/view/{view_id}
  - /blocklists/effective/group/{group_id}

All mutations are audited. No backend-specific logic (BIND9 RPZ)
lives in this module — the driver will consume the effective representation
produced by `app.services.dns_blocklist`.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import uuid
from datetime import datetime
from functools import lru_cache
from pathlib import Path
from typing import Any, Self

import structlog
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field, field_validator, model_validator
from sqlalchemy import func, select
from sqlalchemy import update as sa_update
from sqlalchemy.orm import selectinload

from app.api.deps import DB, CurrentUser, SuperAdmin
from app.core.address_text import parse_address
from app.core.agent_wake import collect_wake, dns_group_channel
from app.core.blocklist_names import (
    clean_entry_name,
    clean_exception_name,
    dedupe_domains,
    render_name,
)
from app.core.celery_dispatch import dispatch
from app.core.permissions import require_resource_permission
from app.core.safe_fetch import (
    FetchRefusedError,
    check_feed_url_shape,
    guard_url,
    has_masked_credentials,
    mask_url_credentials,
)
from app.core.update_nulls import changed_keys, resolve_update_changes, snapshot
from app.drivers.dns import blocklist_capable
from app.models.audit import AuditLog
from app.models.dns import (
    FEED_WILDCARD_MODES,
    DNSBlockList,
    DNSBlockListEntry,
    DNSBlockListException,
    DNSServer,
    DNSServerGroup,
    DNSView,
)
from app.services.dns import technitium_api_scope
from app.services.dns.blocklist_feed_health import feed_sync_state
from app.services.dns.blocklist_templates import (
    BlocklistTemplate,
    TemplateGroupConflict,
    all_profiles,
    all_templates,
    profile_for,
    template_entries,
    template_for,
)
from app.services.dns.memory_estimate import warnings_by_group as memory_warnings_by_group
from app.services.dns_blocklist import (
    build_effective_for_group,
    build_effective_for_view,
    effective_lists_for_group,
    effective_lists_for_view,
    rpz_zone_option_sources,
)
from app.services.dns_blocklist_match import match_domain

logger = structlog.get_logger(__name__)
router = APIRouter(dependencies=[Depends(require_resource_permission("dns_blocklist"))])


VALID_SOURCE_TYPES = {"manual", "url", "file_upload"}
VALID_FEED_FORMATS = {"hosts", "domains", "adblock"}
VALID_BLOCK_MODES = {"nxdomain", "sinkhole"}
VALID_ENTRY_TYPES = {"block", "redirect", "nxdomain"}
# Per-list RPZ options (#3575). The agent re-checks every one of these.
VALID_RPZ_POLICIES = {"nxdomain", "nodata", "drop"}
VALID_RPZ_EDES = {"none", "forged", "blocked", "censored", "filtered", "prohibited"}
MAX_RPZ_POLICY_TTL = 2_147_483_647
RPZ_OPTION_FIELDS = ("rpz_policy", "rpz_ede", "rpz_log", "rpz_max_policy_ttl", "rpz_recursive_only")


def _check_rpz_policy(v: str | None) -> str | None:
    if v is not None and v not in VALID_RPZ_POLICIES:
        raise ValueError(f"rpz_policy must be one of {sorted(VALID_RPZ_POLICIES)}")
    return v


def _check_rpz_ede(v: str | None) -> str | None:
    if v is not None and v not in VALID_RPZ_EDES:
        raise ValueError(f"rpz_ede must be one of {sorted(VALID_RPZ_EDES)}")
    return v


def _check_rpz_ttl(v: int | None) -> int | None:
    if v is not None and not 0 <= v <= MAX_RPZ_POLICY_TTL:
        raise ValueError(f"rpz_max_policy_ttl must be 0 to {MAX_RPZ_POLICY_TTL} seconds")
    return v


# update_interval_hours: 0 = manual refresh only; otherwise the hourly sweep
# refreshes the feed once the interval has passed (#1467). Capped at a year.
MAX_UPDATE_INTERVAL_HOURS = 8760


def _check_wildcard_mode(v: str) -> str:
    """``feed_wildcard_mode`` is ``by_syntax``, ``always`` or ``never`` (#4190)."""
    if v not in FEED_WILDCARD_MODES:
        raise ValueError(f"feed_wildcard_mode must be one of {list(FEED_WILDCARD_MODES)}")
    return v


def _legacy_wildcard_mode(flag: bool) -> str:
    """The pre-#4190 boolean, read as the explicit choice it was."""
    return "always" if flag else "never"


def _check_block_mode(v: str | None) -> str | None:
    """``block_mode`` is ``nxdomain`` or ``sinkhole`` (#2124).

    ``refused`` used to be accepted and is now a 422 naming why: BIND's RPZ
    has no action that answers REFUSED (its actions are NXDOMAIN, NODATA,
    PASSTHRU, DROP, TCP-only and local data), so the mode was rendered as
    NXDOMAIN on the agent and as a dropped query by the control-plane
    renderer — never as what it said.
    """
    if v is None:
        return v
    if v == "refused":
        raise ValueError(
            "block_mode 'refused' is not supported: DNS response-policy zones "
            "have no action that answers REFUSED. Use 'nxdomain' (fail fast "
            "with NXDOMAIN) or 'sinkhole' (answer with a sinkhole address)."
        )
    if v not in VALID_BLOCK_MODES:
        raise ValueError(f"block_mode must be one of {sorted(VALID_BLOCK_MODES)}")
    return v


def _check_sinkhole_ip(v: str | None) -> str | None:
    """A sinkhole address is an IPv4 or IPv6 literal (#2124).

    It is rendered into the RPZ zone as A / AAAA rdata, where anything else
    makes BIND refuse the WHOLE zone (#878). Stored normalised, so
    ``::0`` and ``::`` are one value. Blank means "the default"
    (``0.0.0.0`` and ``::``) and is stored as NULL.
    """
    if v is None:
        return None
    text = v.strip()
    if not text:
        return None
    try:
        return str(parse_address(text))
    except ValueError:
        raise ValueError(f"sinkhole_ip must be an IPv4 or IPv6 address, not {v!r}") from None


def _check_feed_url(v: str | None) -> str | None:
    """A feed URL is ``http(s)://host…``; blank is "no feed" (stored as is).

    Shape only. The address the host resolves to is checked when the list
    is saved (:func:`_guard_feed_target`) and again on every fetch.
    """
    if v is None or not v.strip():
        return v
    return check_feed_url_shape(v)


async def _guard_feed_target(url: str | None) -> None:
    """Refuse a feed URL whose host resolves to loopback / link-local /
    metadata — the same check every fetch repeats. Generic 422: the
    resolved address is logged, not echoed back."""
    if not url or not url.strip():
        return
    try:
        await asyncio.to_thread(guard_url, url, label="dns_blocklist_feed")
    except FetchRefusedError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None


_MASKED_FEED_URL_DETAIL = (
    "feed URL credentials are shown masked; re-enter them in full to change the URL"
)


def _reject_masked_feed_url(url: str | None) -> None:
    """A masked credential (``***``) in a URL being saved is the display form
    coming back, not a password. Saving it would replace the real credential
    with the mask, so it is refused rather than stored."""
    if url and has_masked_credentials(url):
        raise HTTPException(status_code=422, detail=_MASKED_FEED_URL_DETAIL)


def _check_interval(v: int | None) -> int | None:
    if v is not None and not 0 <= v <= MAX_UPDATE_INTERVAL_HOURS:
        raise ValueError(
            f"update_interval_hours must be 0 (manual only) to {MAX_UPDATE_INTERVAL_HOURS}"
        )
    return v


# ── Schemas ─────────────────────────────────────────────────────────────────


class BlockListCreate(BaseModel):
    name: str
    description: str = ""
    category: str = "custom"
    source_type: str = "manual"
    feed_url: str | None = None
    feed_format: str = "hosts"
    update_interval_hours: int = 24
    block_mode: str = "nxdomain"
    sinkhole_ip: str | None = None
    # Per-list RPZ options (#3575), BIND9 only; null = not set. See the model.
    rpz_policy: str | None = None
    rpz_ede: str | None = None
    rpz_log: bool | None = None
    rpz_max_policy_ttl: int | None = None
    rpz_recursive_only: bool | None = None
    # How feed entries treat subdomains — see the model. ``by_syntax`` by default.
    feed_wildcard_mode: str = "by_syntax"
    # Deprecated boolean spelling (#4190): True = "always", False = "never".
    # Ignored when ``feed_wildcard_mode`` is sent.
    feed_entries_are_wildcard: bool | None = None
    enabled: bool = True

    @field_validator("feed_wildcard_mode")
    @classmethod
    def _v_wildcard_mode(cls, v: str) -> str:
        return _check_wildcard_mode(v)

    @model_validator(mode="after")
    def _fold_legacy_wildcard(self) -> Self:
        if "feed_wildcard_mode" not in self.model_fields_set:
            legacy = self.feed_entries_are_wildcard
            if legacy is not None:
                self.feed_wildcard_mode = _legacy_wildcard_mode(legacy)
        self.feed_entries_are_wildcard = None
        return self

    @field_validator("source_type")
    @classmethod
    def _v_source(cls, v: str) -> str:
        if v not in VALID_SOURCE_TYPES:
            raise ValueError(f"source_type must be one of {sorted(VALID_SOURCE_TYPES)}")
        return v

    @field_validator("feed_url")
    @classmethod
    def _v_feed_url(cls, v: str | None) -> str | None:
        return _check_feed_url(v)

    @field_validator("update_interval_hours")
    @classmethod
    def _v_interval(cls, v: int) -> int:
        _check_interval(v)
        return v

    @field_validator("feed_format")
    @classmethod
    def _v_format(cls, v: str) -> str:
        if v not in VALID_FEED_FORMATS:
            raise ValueError(f"feed_format must be one of {sorted(VALID_FEED_FORMATS)}")
        return v

    @field_validator("block_mode")
    @classmethod
    def _v_mode(cls, v: str) -> str:
        _check_block_mode(v)
        return v

    @field_validator("sinkhole_ip")
    @classmethod
    def _v_sinkhole(cls, v: str | None) -> str | None:
        return _check_sinkhole_ip(v)

    @field_validator("rpz_policy")
    @classmethod
    def _v_rpz_policy(cls, v: str | None) -> str | None:
        return _check_rpz_policy(v)

    @field_validator("rpz_ede")
    @classmethod
    def _v_rpz_ede(cls, v: str | None) -> str | None:
        return _check_rpz_ede(v)

    @field_validator("rpz_max_policy_ttl")
    @classmethod
    def _v_rpz_ttl(cls, v: int | None) -> int | None:
        return _check_rpz_ttl(v)


class BlockListUpdate(BaseModel):
    name: str | None = None
    description: str | None = None
    category: str | None = None
    source_type: str | None = None
    feed_url: str | None = None
    feed_format: str | None = None
    update_interval_hours: int | None = None
    block_mode: str | None = None
    sinkhole_ip: str | None = None
    # Per-list RPZ options (#3575), BIND9 only; null = not set. See the model.
    rpz_policy: str | None = None
    rpz_ede: str | None = None
    rpz_log: bool | None = None
    rpz_max_policy_ttl: int | None = None
    rpz_recursive_only: bool | None = None
    feed_wildcard_mode: str | None = None
    # Deprecated boolean spelling (#4190); ``feed_wildcard_mode`` wins. Kept
    # on the model, not folded here: whether it means a change depends on the
    # stored mode (#4446), which only the handler knows.
    feed_entries_are_wildcard: bool | None = None
    enabled: bool | None = None

    @field_validator("feed_wildcard_mode")
    @classmethod
    def _v_wildcard_mode(cls, v: str | None) -> str | None:
        return None if v is None else _check_wildcard_mode(v)

    @field_validator("source_type")
    @classmethod
    def _v_source(cls, v: str | None) -> str | None:
        if v is not None and v not in VALID_SOURCE_TYPES:
            raise ValueError(f"source_type must be one of {sorted(VALID_SOURCE_TYPES)}")
        return v

    @field_validator("feed_url")
    @classmethod
    def _v_feed_url(cls, v: str | None) -> str | None:
        return _check_feed_url(v)

    @field_validator("update_interval_hours")
    @classmethod
    def _v_interval(cls, v: int | None) -> int | None:
        return _check_interval(v)

    @field_validator("feed_format")
    @classmethod
    def _v_format(cls, v: str | None) -> str | None:
        if v is not None and v not in VALID_FEED_FORMATS:
            raise ValueError(f"feed_format must be one of {sorted(VALID_FEED_FORMATS)}")
        return v

    @field_validator("block_mode")
    @classmethod
    def _v_mode(cls, v: str | None) -> str | None:
        return _check_block_mode(v)

    @field_validator("sinkhole_ip")
    @classmethod
    def _v_sinkhole(cls, v: str | None) -> str | None:
        return _check_sinkhole_ip(v)

    @field_validator("rpz_policy")
    @classmethod
    def _v_rpz_policy(cls, v: str | None) -> str | None:
        return _check_rpz_policy(v)

    @field_validator("rpz_ede")
    @classmethod
    def _v_rpz_ede(cls, v: str | None) -> str | None:
        return _check_rpz_ede(v)

    @field_validator("rpz_max_policy_ttl")
    @classmethod
    def _v_rpz_ttl(cls, v: int | None) -> int | None:
        return _check_rpz_ttl(v)


class FeedParseSkipped(BaseModel):
    """Rules the last adblock-format refresh could not enforce (#2123)."""

    regex: int = 0
    modifier: int = 0
    badfilter: int = 0
    # Total of the reason buckets below; kept so older readers still add up (#3519).
    malformed: int = 0
    star_in_name: int = 0
    no_anchor: int = 0
    trailing_dot: int = 0
    start_anchor: int = 0
    bare_star: int = 0
    dotless: int = 0
    other: int = 0
    # hosts / domains feeds: tokens that are not DNS names (#3531).
    invalid_name: int = 0


class BlockListResponse(BaseModel):
    id: uuid.UUID
    name: str
    description: str
    category: str
    source_type: str
    feed_url: str | None
    feed_format: str
    update_interval_hours: int
    block_mode: str
    sinkhole_ip: str | None
    rpz_policy: str | None = None
    rpz_ede: str | None = None
    rpz_log: bool | None = None
    rpz_max_policy_ttl: int | None = None
    rpz_recursive_only: bool | None = None
    feed_wildcard_mode: str
    # Legacy view of ``feed_wildcard_mode``: False only for "never".
    feed_entries_are_wildcard: bool
    enabled: bool
    last_synced_at: datetime | None
    last_sync_status: str | None
    last_sync_error: str | None
    # Last refresh that SUCCEEDED (#2313); NULL = never has.
    last_success_at: datetime | None = None
    # ok | error | stale | never; NULL for a manual list (no feed). One
    # classification shared with the ``dns_blocklist_feed_stale`` alert.
    feed_sync_state: str | None = None
    entry_count: int
    # NULL = no adblock refresh has recorded counts (or not an adblock feed).
    feed_parse_skipped: FeedParseSkipped | None = None
    created_at: datetime
    modified_at: datetime
    applied_group_ids: list[uuid.UUID] = []
    applied_view_ids: list[uuid.UUID] = []
    # #3551 — set when a BIND9 group this list is applied to (directly or
    # through a view) is estimated at 80 % or more of its agents' memory
    # limit. Each view that applies a list loads its own copy of it.
    memory_warning: str | None = None
    # #4573 / #4608 — set when a group this list is applied to (directly or
    # through a view) has no server that renders a blocklist (PowerDNS, Windows
    # DNS, a cloud driver): the list blocks nothing there.
    unapplied_warning: str | None = None
    # #3575 — one RPZ zone merges every list it draws on, and each zone option
    # takes the first enabled list's (by name) value. An entry here means an
    # option THIS list sets is ignored in some zone: ``{"option": "ede",
    # "winner": "<list name>", "winner_value": ..., "zone": "<group or view>"}``.
    rpz_option_conflicts: list[dict[str, Any]] = []

    model_config = {"from_attributes": True}


def _clean_domain(raw: str, *, exception: bool = False) -> str:
    """The stored form of an entry or exception, or 422 saying why the text is
    not a name (#6418). The length is checked so the answer names the limit
    (#5211)."""
    try:
        return clean_exception_name(raw) if exception else clean_entry_name(raw)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


def _check_redirect_target(entry_type: str | None, target: str | None) -> str | None:
    """A ``redirect`` entry needs a target the renderer can serve (#5828).

    Without one the agent answers the entry as the list's block mode; with
    one that cannot be a name (whitespace, an empty label, a label over 63
    characters) it drops the entry, so the domain is listed and not blocked at
    all. Same test as the agent's ``_redirect_rdata``: an IP literal, or a
    name a zone file can hold. Other entry types ignore the target.
    """
    if entry_type != "redirect":
        return target
    text = (target or "").strip()
    if not text:
        raise ValueError("a redirect entry needs a target (an IP address or a host name)")
    if "%" in text:
        # Neither a host name nor an address a zone file can hold.
        raise ValueError(f"redirect target {target!r} is not an IP address or a valid host name")
    try:
        ipaddress.ip_address(text)
    except ValueError:
        name = text.rstrip(".")
        if name.startswith(".") or render_name(name.lower()) is None:
            raise ValueError(
                f"redirect target {target!r} is not an IP address or a valid host name"
            ) from None
    return text


class EntryCreate(BaseModel):
    domain: str
    entry_type: str = "block"
    target: str | None = None
    # Default on: matches Pi-hole / uBlock expectations where adding a
    # domain blocks it AND every subdomain. The operator can uncheck to
    # block only the apex.
    is_wildcard: bool = True
    reason: str = ""

    @field_validator("entry_type")
    @classmethod
    def _v_et(cls, v: str) -> str:
        if v not in VALID_ENTRY_TYPES:
            raise ValueError(f"entry_type must be one of {sorted(VALID_ENTRY_TYPES)}")
        return v

    @model_validator(mode="after")
    def _v_redirect_target(self) -> Self:
        self.target = _check_redirect_target(self.entry_type, self.target)
        return self


class EntryUpdate(BaseModel):
    domain: str | None = None
    entry_type: str | None = None
    target: str | None = None
    is_wildcard: bool | None = None
    reason: str | None = None

    @field_validator("entry_type")
    @classmethod
    def _v_et_upd(cls, v: str | None) -> str | None:
        if v is not None and v not in VALID_ENTRY_TYPES:
            raise ValueError(f"entry_type must be one of {sorted(VALID_ENTRY_TYPES)}")
        return v

    @model_validator(mode="after")
    def _v_redirect_target(self) -> Self:
        # Only checkable here when the body names both; a partial update is
        # checked against the stored row in update_entry.
        if self.entry_type == "redirect" and "target" in self.model_fields_set:
            self.target = _check_redirect_target("redirect", self.target)
        return self


class EntryResponse(BaseModel):
    id: uuid.UUID
    list_id: uuid.UUID
    domain: str
    entry_type: str
    target: str | None
    source: str
    is_wildcard: bool
    reason: str
    added_at: datetime

    model_config = {"from_attributes": True}


class EntryPage(BaseModel):
    total: int
    items: list[EntryResponse]


class BulkAddRequest(BaseModel):
    domains: list[str]
    entry_type: str = "block"
    target: str | None = None
    # As the single add's default (#6753): a domain added by hand covers what
    # is under it unless the caller says otherwise.
    is_wildcard: bool = True

    @field_validator("entry_type")
    @classmethod
    def _v_et(cls, v: str) -> str:
        if v not in VALID_ENTRY_TYPES:
            raise ValueError(f"entry_type must be one of {sorted(VALID_ENTRY_TYPES)}")
        return v

    @model_validator(mode="after")
    def _v_redirect_target(self) -> Self:
        self.target = _check_redirect_target(self.entry_type, self.target)
        return self


class BulkAddResponse(BaseModel):
    added: int
    skipped: int
    total: int


class ExceptionCreate(BaseModel):
    domain: str
    reason: str = ""


class ExceptionUpdate(BaseModel):
    domain: str | None = None
    reason: str | None = None


class ExceptionResponse(BaseModel):
    id: uuid.UUID
    list_id: uuid.UUID
    domain: str
    reason: str
    # manual | feed — a feed row is the feed's own ``@@`` rule (#2123) and is
    # re-synced by every refresh.
    source: str = "manual"
    created_at: datetime

    model_config = {"from_attributes": True}


class AssignmentUpdate(BaseModel):
    # Full sets REPLACE the stored membership (kept for existing clients).
    server_group_ids: list[uuid.UUID] | None = None
    view_ids: list[uuid.UUID] | None = None
    # Deltas (#3737) change only the named ids, applied to the stored sets
    # under a row lock, so a client that only speaks for one group / view
    # cannot drop what another client attached since it last read. Adding an
    # id already present, or removing one that is not, is a no-op. Per
    # dimension a request carries EITHER the full set OR deltas, and never
    # the same id in both add and remove: both are refused with 422 rather
    # than resolved by an order nobody can see from the payload.
    add_server_group_ids: list[uuid.UUID] | None = None
    remove_server_group_ids: list[uuid.UUID] | None = None
    add_view_ids: list[uuid.UUID] | None = None
    remove_view_ids: list[uuid.UUID] | None = None


class RefreshResponse(BaseModel):
    list_id: uuid.UUID
    task_id: str | None
    status: str


class EffectiveEntryResponse(BaseModel):
    domain: str
    action: str
    block_mode: str
    sinkhole_ip: str | None
    target: str | None
    is_wildcard: bool
    list_id: uuid.UUID
    list_name: str


class EffectiveBlocklistResponse(BaseModel):
    scope: str
    scope_id: uuid.UUID
    entries: list[EffectiveEntryResponse]
    exceptions: list[str]
    lists: list[uuid.UUID]


# ── Helpers ─────────────────────────────────────────────────────────────────


async def _require_list(list_id: uuid.UUID, db: DB) -> DNSBlockList:
    result = await db.execute(
        select(DNSBlockList)
        .where(DNSBlockList.id == list_id)
        .options(
            selectinload(DNSBlockList.server_groups),
            selectinload(DNSBlockList.views),
        )
    )
    bl = result.scalar_one_or_none()
    if bl is None:
        raise HTTPException(status_code=404, detail="Blocklist not found")
    return bl


def _to_response(bl: DNSBlockList) -> BlockListResponse:
    return BlockListResponse(
        id=bl.id,
        name=bl.name,
        description=bl.description,
        category=bl.category,
        source_type=bl.source_type,
        # Credentials in the feed URL (userinfo, ``?token=``) are masked for
        # every reader; the stored URL is used only to fetch. An edit that
        # sends the masked form back unchanged keeps the stored URL.
        feed_url=mask_url_credentials(bl.feed_url) if bl.feed_url else bl.feed_url,
        feed_format=bl.feed_format,
        update_interval_hours=bl.update_interval_hours,
        block_mode=bl.block_mode,
        sinkhole_ip=bl.sinkhole_ip,
        rpz_policy=bl.rpz_policy,
        rpz_ede=bl.rpz_ede,
        rpz_log=bl.rpz_log,
        rpz_max_policy_ttl=bl.rpz_max_policy_ttl,
        rpz_recursive_only=bl.rpz_recursive_only,
        feed_wildcard_mode=bl.feed_wildcard_mode,
        feed_entries_are_wildcard=bl.feed_entries_are_wildcard,
        enabled=bl.enabled,
        last_synced_at=bl.last_synced_at,
        last_sync_status=bl.last_sync_status,
        last_sync_error=bl.last_sync_error,
        last_success_at=bl.last_success_at,
        feed_sync_state=feed_sync_state(bl),
        entry_count=bl.entry_count,
        feed_parse_skipped=(
            FeedParseSkipped(**bl.feed_parse_skipped) if bl.feed_parse_skipped else None
        ),
        created_at=bl.created_at,
        modified_at=bl.modified_at,
        applied_group_ids=[g.id for g in bl.server_groups],
        applied_view_ids=[v.id for v in bl.views],
    )


# Which drivers render a blocklist is the driver's ``blocklist`` capability
# (``app.drivers.dns.blocklist_capable``). A group whose servers all lack it
# applies nothing (#4573, #4608).
async def _refuse_blocklist_inert_groups(db: DB, group_ids: set[uuid.UUID]) -> None:
    """422 when a newly assigned group has servers and none renders a
    blocklist. Transition-only, like the Technitium refusal: the caller passes
    the NEWLY assigned groups, so a stored assignment stays editable and
    removable (its response carries ``unapplied_warning``).
    """
    for name in sorted((await _inert_group_names(db, group_ids)).values()):
        raise HTTPException(
            status_code=422,
            detail=(
                f"Group {name!r} has no server that can apply a blocklist: only BIND9 "
                "and agent-managed Technitium do, and its servers use drivers with no "
                "RPZ (PowerDNS, Windows DNS, cloud DNS). Assign the list to a BIND9 group."
            ),
        )


def _sets_rpz_option(bl: DNSBlockList) -> bool:
    return any(getattr(bl, f) is not None for f in RPZ_OPTION_FIELDS)


async def _refuse_rpz_options_off_bind9(
    db: DB, bl: DNSBlockList, group_ids: set[uuid.UUID], *, sets: bool | None = None
) -> None:
    """422 when ``bl`` sets a per-list RPZ option (#3575) and one of
    ``group_ids`` has a server that is not BIND9: only named applies them, as
    only it reads ``allow_query_cache`` (#2264). Transition-only, like
    :func:`_refuse_blocklist_inert_groups`: callers pass the groups the list is
    newly applied to, or all of them when an option is newly set."""
    if not group_ids or not (_sets_rpz_option(bl) if sets is None else sets):
        return
    rows = (
        await db.execute(
            select(DNSServerGroup.name)
            .join(DNSServer, DNSServer.group_id == DNSServerGroup.id)
            .where(DNSServer.group_id.in_(group_ids), DNSServer.driver != "bind9")
            .distinct()
        )
    ).scalars()
    for name in sorted(rows):
        raise HTTPException(
            status_code=422,
            detail=(
                f"Group {name!r} has a server that is not BIND9, and only BIND9 applies the "
                "RPZ options rpz_policy, rpz_ede, rpz_log, rpz_max_policy_ttl and "
                "rpz_recursive_only. Clear them, or apply the list to BIND9 groups only."
            ),
        )


async def _inert_group_names(
    db: DB,
    group_ids: set[uuid.UUID],
    *,
    include_empty: bool = False,
    empty_out: set[uuid.UUID] | None = None,
) -> dict[uuid.UUID, str]:
    """Groups among ``group_ids`` that render no blocklist. A group with no
    server renders nothing too, but assigning to one stays allowed (the server
    may come later), so only the warning passes ``include_empty`` (#5394)."""
    if not group_ids:
        return {}
    rows = (
        await db.execute(
            select(DNSServer.group_id, DNSServer.driver).where(DNSServer.group_id.in_(group_ids))
        )
    ).all()
    capable: dict[uuid.UUID, bool] = {}
    for gid, driver in rows:
        capable[gid] = capable.get(gid, False) or blocklist_capable(driver)
    inert = {
        gid for gid in (group_ids if include_empty else capable) if not capable.get(gid, False)
    }
    if empty_out is not None:
        empty_out.update(inert - capable.keys())
    if not inert:
        return {}
    rows = (
        await db.execute(
            select(DNSServerGroup.id, DNSServerGroup.name).where(DNSServerGroup.id.in_(inert))
        )
    ).all()
    return {gid: name for gid, name in rows}


async def _with_memory_warnings(db: DB, lists: list[DNSBlockList]) -> list[BlockListResponse]:
    """Responses for ``lists``, each carrying its groups' memory warning
    (#3551). One estimate per affected group, however many lists share it."""
    out = [_to_response(bl) for bl in lists]
    warns = await memory_warnings_by_group(
        db, [gid for bl in lists for gid in sorted(_blocklist_group_ids(bl))]
    )
    empty_ids: set[uuid.UUID] = set()
    inert_by_id = await _inert_group_names(
        db,
        {gid for bl in lists for gid in _blocklist_group_ids(bl)},
        include_empty=True,
        empty_out=empty_ids,
    )
    for resp, bl in zip(out, lists, strict=True):
        hit = next((warns[g] for g in sorted(_blocklist_group_ids(bl)) if g in warns), None)
        if hit is not None:
            resp.memory_warning = hit.message
        inert = {n for g, n in inert_by_id.items() if g in _blocklist_group_ids(bl)}
        if inert:
            resp.unapplied_warning = (
                "No server in these groups renders a blocklist, so this list blocks nothing on: "
                + ", ".join(sorted(inert))
                + "."
            )
            if any(g in empty_ids and g in _blocklist_group_ids(bl) for g in inert_by_id):
                resp.unapplied_warning += (
                    " A group with no server renders nothing until a server joins it."
                )
    return out


async def _rpz_option_conflicts(db: DB, bl: DNSBlockList) -> list[dict[str, Any]]:
    """The zone options ``bl`` sets that another list overrides (#3575), per
    zone ``bl`` feeds: its groups' zones and the zones of those groups' views."""
    if not bl.enabled or not _sets_rpz_option(bl):
        return []
    zones: list[tuple[str, list[DNSBlockList]]] = []
    views = (
        (await db.execute(select(DNSView).where(DNSView.group_id.in_(_blocklist_group_ids(bl)))))
        .scalars()
        .all()
        if _blocklist_group_ids(bl)
        else []
    )
    for gid in sorted(_blocklist_group_ids(bl), key=str):
        lists = await effective_lists_for_group(db, gid)
        group = await db.get(DNSServerGroup, gid)
        if lists and group is not None:
            zones.append((f"group {group.name}", lists))
    for v in sorted(views, key=lambda x: x.name):
        vlists = await effective_lists_for_view(db, v.id)
        if vlists:
            zones.append((f"view {v.name}", vlists))
    out: list[dict[str, Any]] = []
    for zone, lists in zones:
        if bl.id not in {x.id for x in lists}:
            continue
        for key, (value, owner) in rpz_zone_option_sources(lists).items():
            mine = getattr(bl, "rpz_" + key)
            if owner.id != bl.id and mine is not None and mine != value:
                out.append(
                    {"option": key, "winner": owner.name, "winner_value": value, "zone": zone}
                )
    return out


async def _respond(db: DB, bl: DNSBlockList) -> BlockListResponse:
    resp = (await _with_memory_warnings(db, [bl]))[0]
    resp.rpz_option_conflicts = await _rpz_option_conflicts(db, bl)
    return resp


def _blocklist_group_ids(bl: DNSBlockList) -> set[uuid.UUID]:
    """Server-group ids whose rendered RPZ config a change to ``bl`` affects.

    Union of the blocklist's directly-assigned ``server_groups`` and the
    groups owning any ``view`` the blocklist is scoped to. Both relationships
    must already be eager-loaded (``_require_list`` does this via
    ``selectinload``); ``view.group_id`` is a plain loaded column so reading
    it triggers no async-lazy relationship load (no MissingGreenlet).
    """
    gids: set[uuid.UUID] = {g.id for g in bl.server_groups}
    gids.update(v.group_id for v in bl.views)
    return gids


def _wake_blocklist_groups(bl: DNSBlockList) -> None:
    """Stash a DNS-group wake for every group affected by a change to ``bl``.

    Safe no-op when the blocklist is unassigned (e.g. just-created) — no group
    renders it yet, so there's nothing to wake.
    """
    for gid in _blocklist_group_ids(bl):
        collect_wake(dns_group_channel(gid))


def _audit(
    current_user: Any,
    action: str,
    resource_type: str,
    resource_id: str,
    resource_display: str,
    changed_fields: list[str] | None = None,
) -> AuditLog:
    return AuditLog(
        user_id=current_user.id,
        user_display_name=current_user.display_name,
        auth_source=current_user.auth_source,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        resource_display=resource_display,
        changed_fields=changed_fields,
        result="success",
    )


# ── Curated catalog ─────────────────────────────────────────────────────────


_CATALOG_PATH = Path(__file__).resolve().parents[3] / "data" / "dns_blocklist_catalog.json"


@lru_cache(maxsize=1)
def _load_catalog() -> dict[str, Any]:
    """Load the static blocklist catalog JSON shipped with the app.

    Memoised — the file is read once per process. Operators who want a
    fresh snapshot from upstream get it via the next release.
    """
    with open(_CATALOG_PATH, encoding="utf-8") as f:
        return json.load(f)


class CatalogSource(BaseModel):
    id: str
    name: str
    description: str
    category: str
    feed_url: str
    feed_format: str
    license: str
    homepage: str | None = None
    recommended: bool = False
    # Absent on every current entry, meaning True — see _build_from_source.
    entries_are_wildcard: bool = True


class CatalogTemplateGroup(BaseModel):
    id: str
    name: str
    target: str
    domain_count: int
    default: bool
    note: str | None = None
    conflicts_with: list[str] = []


class CatalogTemplate(BaseModel):
    id: str
    name: str
    description: str
    category: str
    block_mode: str
    groups: list[CatalogTemplateGroup]


class CatalogProfile(BaseModel):
    id: str
    name: str
    description: str
    source_ids: list[str]
    template_ids: list[str]
    note: str | None = None


class CatalogResponse(BaseModel):
    version: str
    comment: str
    sources: list[CatalogSource]
    templates: list[CatalogTemplate]
    profiles: list[CatalogProfile]


class SubscribeFromCatalogRequest(BaseModel):
    source_id: str
    # Operator can override the default name (handy if they're subscribing to
    # the same source twice with different scopes).
    name: str | None = None
    update_interval_hours: int = 24
    block_mode: str = "nxdomain"
    enabled: bool = True

    @field_validator("block_mode")
    @classmethod
    def _v_bm(cls, v: str) -> str:
        # Was unvalidated: any string reached the row and the renderers.
        _check_block_mode(v)
        return v


@router.get("/blocklists/catalog", response_model=CatalogResponse)
async def get_blocklist_catalog(_: CurrentUser) -> CatalogResponse:
    """Return the curated catalog of blocklist sources, templates, profiles.

    Three kinds of thing, all applied the same way — pick one, click apply:

    * **sources** — well-known remote feeds (StevenBlack, Hagezi, OISD,
      AdGuard, Phishing Army, URLhaus, …). ``POST /blocklists/from-catalog``
      creates a ``source_type="url"`` list the refresh task then populates.
    * **templates** — entry sets shipped inline rather than fetched, for
      rules that have no upstream feed. ``POST /blocklists/from-template``
      creates a ``source_type="manual"`` list with the entries already in
      it. Group ``domain_count`` is returned instead of the domains
      themselves: the SafeSearch template alone carries 269 names, and no
      caller needs them to render a picker.
    * **profiles** — named compositions of the above, applied together by
      ``POST /blocklists/apply-profile``.
    """
    raw = _load_catalog()
    return CatalogResponse(
        version=raw["version"],
        comment=raw["comment"],
        sources=[CatalogSource(**s) for s in raw["sources"]],
        templates=[
            CatalogTemplate(
                id=t.id,
                name=t.name,
                description=t.description,
                category=t.category,
                block_mode=t.block_mode,
                groups=[
                    CatalogTemplateGroup(
                        id=g.id,
                        name=g.name,
                        target=g.target,
                        domain_count=len(g.domains),
                        default=g.default,
                        note=g.note,
                        conflicts_with=list(g.conflicts_with),
                    )
                    for g in t.groups
                ],
            )
            for t in all_templates()
        ],
        profiles=[
            CatalogProfile(
                id=p.id,
                name=p.name,
                description=p.description,
                source_ids=list(p.source_ids),
                template_ids=list(p.template_ids),
                note=p.note,
            )
            for p in all_profiles()
        ],
    )


@router.post(
    "/blocklists/from-catalog",
    response_model=BlockListResponse,
    status_code=status.HTTP_201_CREATED,
)
async def subscribe_from_catalog(
    body: SubscribeFromCatalogRequest, db: DB, current_user: SuperAdmin
) -> BlockListResponse:
    """Create a ``DNSBlockList`` subscribed to a catalog entry.

    Equivalent to ``POST /blocklists`` with the catalog entry's URL,
    format, name, and category prefilled. The operator can override
    the name (so they can subscribe to the same upstream twice with
    different scopes); everything else comes from the catalog.
    """
    catalog = _load_catalog()
    src = next((s for s in catalog["sources"] if s["id"] == body.source_id), None)
    if src is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Catalog entry '{body.source_id}' not found",
        )
    name = body.name or src["name"]
    await _assert_name_free(db, name)
    bl = _build_from_source(
        src,
        name,
        update_interval_hours=body.update_interval_hours,
        block_mode=body.block_mode,
        enabled=body.enabled,
    )
    db.add(bl)
    await db.flush()
    db.add(
        _audit(
            current_user,
            "create",
            "dns_blocklist",
            str(bl.id),
            bl.name,
        )
    )
    await db.commit()
    reloaded = await _require_list(bl.id, db)

    _enqueue_initial_refresh(bl)
    _wake_blocklist_groups(reloaded)
    logger.info(
        "dns_blocklist_subscribed_from_catalog",
        list_id=str(bl.id),
        source_id=body.source_id,
    )
    return await _respond(db, reloaded)


# ── Built-in templates + profiles (issue #878) ──────────────────────────────


async def _assert_name_free(db: DB, name: str) -> None:
    existing = await db.execute(select(DNSBlockList).where(DNSBlockList.name == name))
    if existing.scalar_one_or_none():
        raise HTTPException(
            status_code=409,
            detail=f"A blocklist named '{name}' already exists",
        )


def _build_from_source(
    src: dict[str, Any],
    name: str,
    *,
    update_interval_hours: int,
    block_mode: str,
    enabled: bool,
) -> DNSBlockList:
    return DNSBlockList(
        name=name,
        description=src["description"],
        category=src["category"],
        source_type="url",
        feed_url=src["feed_url"],
        feed_format=src["feed_format"],
        update_interval_hours=update_interval_hours,
        block_mode=block_mode,
        # Per-source ``wildcard_mode`` (#4190), default ``by_syntax``: the
        # entry follows its line's syntax. Set to ``always`` for a
        # plain-domain feed whose publisher means "this domain and
        # everything under it" (HaGeZi's ``wildcard/`` lists, OISD
        # ``domainswild``), where a bare line would otherwise read as exact.
        feed_wildcard_mode=str(src.get("wildcard_mode", "by_syntax")),
        enabled=enabled,
    )


def _enqueue_initial_refresh(bl: DNSBlockList) -> None:
    """Populate a freshly-subscribed feed without a manual Refresh click.

    Same work the explicit ``/refresh`` endpoint enqueues. Failure to
    enqueue is logged, never raised: the list row is already committed
    and the scheduled sweep will pick it up, so turning a broker hiccup
    into a 500 would lose a valid subscription for nothing.
    """
    if not bl.enabled or bl.source_type != "url":
        return
    from app.tasks.dns import refresh_blocklist_feed

    try:
        refresh_blocklist_feed.delay(str(bl.id))
    except Exception as e:  # noqa: BLE001
        logger.warning(
            "blocklist_initial_refresh_enqueue_failed",
            list_id=str(bl.id),
            error=str(e),
        )


class FromTemplateRequest(BaseModel):
    template_id: str
    name: str | None = None
    # None ⇒ the template's default groups. An explicit [] means "none",
    # which is refused below rather than quietly creating an empty list.
    group_ids: list[str] | None = None
    block_mode: str | None = None
    enabled: bool = True

    @field_validator("block_mode")
    @classmethod
    def _v_bm(cls, v: str | None) -> str | None:
        return _check_block_mode(v)


async def _materialise_template(
    db: DB,
    template: BlocklistTemplate,
    *,
    name: str,
    group_ids: list[str] | None,
    block_mode: str | None,
    enabled: bool,
) -> DNSBlockList:
    """Create a manual list carrying the template's rendered entries.

    Flushes but does not commit — the caller owns the transaction so a
    profile can apply several of these atomically.
    """
    try:
        entries = template_entries(template, group_ids)
    except TemplateGroupConflict as e:
        raise HTTPException(status_code=422, detail=str(e)) from e
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e

    if not entries:
        raise HTTPException(
            status_code=400,
            detail=(
                f"No groups selected for template '{template.id}', so the list "
                f"would be empty. Available groups: "
                f"{', '.join(g.id for g in template.groups)}"
            ),
        )

    bl = DNSBlockList(
        name=name,
        description=template.description,
        category=template.category,
        source_type="manual",
        feed_url=None,
        # There is no feed to refresh, so the cadence is meaningless here;
        # 0 says so rather than advertising a 24 h refresh that can never
        # happen. (Feed refresh is enqueue-driven today — subscribe and the
        # explicit /refresh button — so nothing polls this field yet.)
        update_interval_hours=0,
        block_mode=block_mode or template.block_mode,
        enabled=enabled,
        entry_count=len(entries),
    )
    db.add(bl)
    await db.flush()

    db.add_all(
        [
            DNSBlockListEntry(
                list_id=bl.id,
                domain=e.domain,
                entry_type=e.entry_type,
                target=e.target,
                is_wildcard=e.is_wildcard,
                # "manual", not "feed": the refresh task diffs feed-sourced
                # rows against the fetched set and deletes what is missing.
                # These rows have no feed, so a stray refresh would wipe them.
                source="manual",
                reason=e.reason,
            )
            for e in entries
        ]
    )
    return bl


@router.post(
    "/blocklists/from-template",
    response_model=BlockListResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_from_template(
    body: FromTemplateRequest, db: DB, current_user: SuperAdmin
) -> BlockListResponse:
    """Create a manual blocklist from a built-in template.

    Unlike ``/from-catalog`` there is nothing to fetch: the entries ship
    in the catalog file and are written straight into the new list, so it
    is usable the moment this returns.
    """
    template = template_for(body.template_id)
    if template is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Template '{body.template_id}' not found",
        )
    name = body.name or template.name
    await _assert_name_free(db, name)

    bl = await _materialise_template(
        db,
        template,
        name=name,
        group_ids=body.group_ids,
        block_mode=body.block_mode,
        enabled=body.enabled,
    )
    db.add(_audit(current_user, "create", "dns_blocklist", str(bl.id), bl.name))
    await db.commit()

    reloaded = await _require_list(bl.id, db)
    _wake_blocklist_groups(reloaded)
    logger.info(
        "dns_blocklist_created_from_template",
        list_id=str(bl.id),
        template_id=template.id,
        entries=reloaded.entry_count,
    )
    return await _respond(db, reloaded)


class ApplyProfileRequest(BaseModel):
    profile_id: str
    enabled: bool = True


class AppliedItem(BaseModel):
    kind: str  # "source" | "template"
    catalog_id: str
    name: str
    list_id: uuid.UUID | None = None
    # "created" | "skipped_existing" | "skipped_missing"
    # (``skipped_missing`` = the profile names a catalog id this release
    # does not ship — a packaging bug, reported rather than raised.)
    status: str


class ApplyProfileResponse(BaseModel):
    profile_id: str
    created: int
    skipped: int
    items: list[AppliedItem]


@router.post("/blocklists/apply-profile", response_model=ApplyProfileResponse)
async def apply_profile(
    body: ApplyProfileRequest, db: DB, current_user: SuperAdmin
) -> ApplyProfileResponse:
    """Apply a named profile — several feeds and templates in one action.

    Nothing is scoped to a group or view here. A profile that auto-applied
    itself everywhere would filter the server VLAN along with the kids'
    one, so assignment stays a deliberate second step via
    ``PUT /blocklists/{id}/assignments``.

    Re-applying is safe: an entry whose list name is already taken is
    reported as ``skipped_existing`` rather than failing the whole call,
    so a profile that gained a source in a later release can be re-run to
    pick up just the new one.
    """
    profile = profile_for(body.profile_id)
    if profile is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Profile '{body.profile_id}' not found",
        )

    catalog = _load_catalog()
    by_id = {s["id"]: s for s in catalog["sources"]}
    items: list[AppliedItem] = []
    fresh_feeds: list[DNSBlockList] = []
    created_lists: list[DNSBlockList] = []

    # Names claimed in one pass, so a profile naming the same list twice
    # collides here rather than at flush.
    existing_names = set((await db.execute(select(DNSBlockList.name))).scalars().all())

    for source_id in profile.source_ids:
        src = by_id.get(source_id)
        if src is None:
            # A profile referencing an unknown source is a packaging bug,
            # not operator error. Report it and keep applying the rest.
            logger.warning(
                "blocklist_profile_unknown_source",
                profile_id=profile.id,
                source_id=source_id,
            )
            items.append(
                AppliedItem(
                    kind="source",
                    catalog_id=source_id,
                    name=source_id,
                    status="skipped_missing",
                )
            )
            continue
        if src["name"] in existing_names:
            items.append(
                AppliedItem(
                    kind="source",
                    catalog_id=source_id,
                    name=src["name"],
                    status="skipped_existing",
                )
            )
            continue
        bl = _build_from_source(
            src,
            src["name"],
            update_interval_hours=24,
            block_mode="nxdomain",
            enabled=body.enabled,
        )
        db.add(bl)
        await db.flush()
        existing_names.add(bl.name)
        fresh_feeds.append(bl)
        created_lists.append(bl)
        items.append(
            AppliedItem(
                kind="source",
                catalog_id=source_id,
                name=bl.name,
                list_id=bl.id,
                status="created",
            )
        )

    for template_id in profile.template_ids:
        template = template_for(template_id)
        if template is None:
            logger.warning(
                "blocklist_profile_unknown_template",
                profile_id=profile.id,
                template_id=template_id,
            )
            items.append(
                AppliedItem(
                    kind="template",
                    catalog_id=template_id,
                    name=template_id,
                    status="skipped_missing",
                )
            )
            continue
        if template.name in existing_names:
            items.append(
                AppliedItem(
                    kind="template",
                    catalog_id=template_id,
                    name=template.name,
                    status="skipped_existing",
                )
            )
            continue
        bl = await _materialise_template(
            db,
            template,
            name=template.name,
            group_ids=None,
            block_mode=None,
            enabled=body.enabled,
        )
        existing_names.add(bl.name)
        created_lists.append(bl)
        items.append(
            AppliedItem(
                kind="template",
                catalog_id=template_id,
                name=bl.name,
                list_id=bl.id,
                status="created",
            )
        )

    for bl in created_lists:
        db.add(_audit(current_user, "create", "dns_blocklist", str(bl.id), bl.name))
    await db.commit()

    # Enqueued after commit — the rows must exist before a worker looks
    # them up, and the worker runs in a different process.
    for bl in fresh_feeds:
        _enqueue_initial_refresh(bl)

    created = sum(1 for i in items if i.status == "created")
    logger.info(
        "dns_blocklist_profile_applied",
        profile_id=profile.id,
        created=created,
        total=len(items),
    )
    return ApplyProfileResponse(
        profile_id=profile.id,
        created=created,
        skipped=len(items) - created,
        items=items,
    )


# ── Blocklist CRUD ──────────────────────────────────────────────────────────


class MatchedEntryResponse(BaseModel):
    list_id: uuid.UUID
    list_name: str
    source_type: str
    block_mode: str
    sinkhole_ip: str | None
    enabled: bool
    entry_id: uuid.UUID
    entry_domain: str
    is_wildcard: bool
    entry_source: str
    entry_type: str
    target: str | None
    reason: str
    # The list is enabled and assigned to the queried view, or to the queried
    # group when a server of it renders blocking lists (#5778).
    applies_here: bool
    # An exception takes this entry out for the queried name.
    excepted: bool


class MatchedExceptionResponse(BaseModel):
    list_id: uuid.UUID
    list_name: str
    exception_id: uuid.UUID
    domain: str
    source: str
    applies_here: bool


class BlocklistMatchResponse(BaseModel):
    domain: str
    # blocked | allowed | none, over the lists that apply to the group / view.
    effective: str
    matches: list[MatchedEntryResponse]
    exceptions: list[MatchedExceptionResponse]


@router.get("/blocklists/match", response_model=BlocklistMatchResponse)
async def match_blocklists(
    db: DB,
    _: CurrentUser,
    domain: str,
    group_id: uuid.UUID | None = None,
    view_id: uuid.UUID | None = None,
) -> BlocklistMatchResponse:
    """Which blocking lists hold an entry or exception covering ``domain``,
    and whether the name is blocked for ``group_id`` / ``view_id`` (#4250).

    Looks up the name and its parent suffixes only; it never reads a whole
    list. Declared before ``/blocklists/{list_id}`` so ``match`` is not
    parsed as a list id."""
    try:
        res = await match_domain(db, domain, group_id=group_id, view_id=view_id)
    except ValueError:
        raise HTTPException(status_code=422, detail="Invalid domain") from None
    return BlocklistMatchResponse(
        domain=res.domain,
        effective=res.effective,
        matches=[MatchedEntryResponse(**vars(m)) for m in res.matches],
        exceptions=[MatchedExceptionResponse(**vars(e)) for e in res.exceptions],
    )


@router.get("/blocklists", response_model=list[BlockListResponse])
async def list_blocklists(db: DB, _: CurrentUser) -> list[BlockListResponse]:
    result = await db.execute(
        select(DNSBlockList)
        .options(
            selectinload(DNSBlockList.server_groups),
            selectinload(DNSBlockList.views),
        )
        .order_by(DNSBlockList.name)
    )
    rows = list(result.scalars().all())
    out = await _with_memory_warnings(db, rows)
    for resp, bl in zip(out, rows, strict=True):
        resp.rpz_option_conflicts = await _rpz_option_conflicts(db, bl)
    return out


@router.post(
    "/blocklists",
    response_model=BlockListResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_blocklist(
    body: BlockListCreate, db: DB, current_user: SuperAdmin
) -> BlockListResponse:
    existing = await db.execute(select(DNSBlockList).where(DNSBlockList.name == body.name))
    if existing.scalar_one_or_none():
        raise HTTPException(status_code=409, detail="A blocklist with that name already exists")
    _reject_masked_feed_url(body.feed_url)
    await _guard_feed_target(body.feed_url)

    bl = DNSBlockList(**body.model_dump(exclude={"feed_entries_are_wildcard"}))
    db.add(bl)
    await db.flush()
    db.add(
        _audit(
            current_user,
            "create",
            "dns_blocklist",
            str(bl.id),
            bl.name,
        )
    )
    await db.commit()
    reloaded = await _require_list(bl.id, db)
    _wake_blocklist_groups(reloaded)
    logger.info("dns_blocklist_created", list_id=str(bl.id), name=bl.name)
    return await _respond(db, reloaded)


@router.get("/blocklists/{list_id}", response_model=BlockListResponse)
async def get_blocklist(list_id: uuid.UUID, db: DB, _: CurrentUser) -> BlockListResponse:
    bl = await _require_list(list_id, db)
    return await _respond(db, bl)


async def _apply_list_update(
    db: DB, list_id: uuid.UUID, body: BlockListUpdate
) -> tuple[DNSBlockList, bool, list[str]]:
    """Set the changed list fields; no audit row, no commit.

    Returns ``(list, resync_for_syntax, changed_fields)``. Shared by
    ``update_blocklist`` and the all-or-nothing edit (#5430).
    """
    bl = await _require_list(list_id, db)
    # #1563 — explicit null clears feed_url / sinkhole_ip; null for a
    # NOT NULL column is a 422.
    changes = resolve_update_changes(
        body,
        exclude={"feed_entries_are_wildcard"},
        clearable={"feed_url", "sinkhole_ip", *RPZ_OPTION_FIELDS},
        non_nullable={
            "name",
            "description",
            "category",
            "source_type",
            "feed_format",
            "update_interval_hours",
            "block_mode",
            "feed_wildcard_mode",
            "enabled",
        },
    )
    legacy = body.feed_entries_are_wildcard
    if (
        legacy is not None
        and "feed_wildcard_mode" not in body.model_fields_set
        # The read model reports True for everything but "never", so a client
        # echoing back what it GOT sends the value the stored mode already
        # derives; that is no change, and must not collapse by_syntax into
        # always (#4446).
        and legacy != (bl.feed_wildcard_mode != "never")
    ):
        changes["feed_wildcard_mode"] = _legacy_wildcard_mode(legacy)
    if (
        "feed_url" in changes
        and changes["feed_url"]
        and bl.feed_url
        and changes["feed_url"] != bl.feed_url
        and changes["feed_url"] == mask_url_credentials(bl.feed_url)
    ):
        # The masked form the API returned, sent back as is (an edit of
        # another field): the URL did not change, keep the stored one.
        del changes["feed_url"]
    if "feed_url" in changes:
        _reject_masked_feed_url(changes["feed_url"])
        await _guard_feed_target(changes["feed_url"])
    wildcard_flipped = (
        "feed_wildcard_mode" in changes and changes["feed_wildcard_mode"] != bl.feed_wildcard_mode
    )
    before = snapshot(bl, changes)
    # #3575 — an option newly set, before anything is assigned to ``bl``.
    await _refuse_rpz_options_off_bind9(
        db,
        bl,
        _blocklist_group_ids(bl),
        sets=any(
            changes.get(f) is not None and changes[f] != before.get(f) for f in RPZ_OPTION_FIELDS
        ),
    )
    for k, v in changes.items():
        setattr(bl, k, v)

    # ``by_syntax`` cannot be restamped from the stored rows (they do not
    # remember which syntax they came from); the refresh below does it.
    resync_for_syntax = wildcard_flipped and bl.feed_wildcard_mode == "by_syntax"
    if wildcard_flipped and not resync_for_syntax:
        # Restamp the rows already stored (#894). The refresh task diffs by
        # domain and never revisits an unchanged one, so without this the
        # toggle would appear to do nothing until a feed's contents
        # happened to churn — the operator's stated intent silently
        # deferred for days.
        #
        # Feed rows only. A manual entry's ``is_wildcard`` is that row's own
        # setting, and someone who unchecked "include subdomains" on one
        # domain did not ask for a list-wide switch to overwrite it.
        #
        # One statement, in the same transaction as the flag write, and
        # deliberately so: the flag and the rows it describes must not be
        # able to disagree, and a background job would set the flag while
        # the rows lagged — reintroducing the exact "silently deferred"
        # state this restamp exists to prevent. Measured at **~7 s** on
        # the largest catalog feed (Hagezi Gambling, 464k rows) on a
        # 2-core dev box, which is slow for a click but nowhere near an
        # HTTP timeout. Revisit if a list an order of magnitude larger
        # ever becomes normal.
        await db.execute(
            sa_update(DNSBlockListEntry)
            .where(
                DNSBlockListEntry.list_id == bl.id,
                DNSBlockListEntry.source == "feed",
            )
            .values(is_wildcard=bl.feed_wildcard_mode == "always")
        )
    return bl, resync_for_syntax, changed_keys(before, changes)


@router.put("/blocklists/{list_id}", response_model=BlockListResponse)
async def update_blocklist(
    list_id: uuid.UUID, body: BlockListUpdate, db: DB, current_user: SuperAdmin
) -> BlockListResponse:
    bl, resync_for_syntax, changed_fields = await _apply_list_update(db, list_id, body)
    db.add(
        _audit(
            current_user,
            "update",
            "dns_blocklist",
            str(bl.id),
            bl.name,
            changed_fields=changed_fields,
        )
    )
    await db.commit()
    reloaded = await _require_list(list_id, db)
    _wake_blocklist_groups(reloaded)
    if resync_for_syntax:
        _enqueue_initial_refresh(reloaded)
    return await _respond(db, reloaded)


@router.delete("/blocklists/{list_id}", status_code=204)
async def delete_blocklist(list_id: uuid.UUID, db: DB, current_user: SuperAdmin) -> None:
    bl = await _require_list(list_id, db)
    # Capture affected groups from the eager-loaded assignments BEFORE the
    # delete (the association rows go away with the cascade).
    _wake_blocklist_groups(bl)
    db.add(_audit(current_user, "delete", "dns_blocklist", str(bl.id), bl.name))
    await db.delete(bl)
    await db.commit()


# ── Assignments ─────────────────────────────────────────────────────────────


async def _apply_assignments(
    db: DB, list_id: uuid.UUID, body: AssignmentUpdate
) -> tuple[DNSBlockList | None, list[str], set[uuid.UUID]]:
    """Validate and apply the scope change; no audit row, no commit.

    Returns ``(list, changed, old_group_ids)``; ``list`` is None when the
    request asked for nothing. Shared by ``update_assignments`` and the
    all-or-nothing edit (#5430).
    """
    for dim, full, add, remove in (
        (
            "server_group_ids",
            body.server_group_ids,
            body.add_server_group_ids,
            body.remove_server_group_ids,
        ),
        ("view_ids", body.view_ids, body.add_view_ids, body.remove_view_ids),
    ):
        if full is not None and (add or remove):
            raise HTTPException(
                status_code=422,
                detail=(
                    f"Send either {dim} (the full set) or add_{dim} / remove_{dim} "
                    f"(changes to the stored set), not both."
                ),
            )
        both = set(add or []) & set(remove or [])
        if both:
            raise HTTPException(
                status_code=422,
                detail=f"The same id is in both add_{dim} and remove_{dim}: "
                + ", ".join(sorted(str(i) for i in both)),
            )
    if (
        body.server_group_ids is None
        and body.view_ids is None
        and not any(
            (
                body.add_server_group_ids,
                body.remove_server_group_ids,
                body.add_view_ids,
                body.remove_view_ids,
            )
        )
    ):
        # Nothing asked for: no audit row, no agent wake (an untouched Save
        # scope sends ``{}``).
        return None, [], set()

    # Serialise writers of this list's assignments: the relationships are
    # read below and rewritten, so without the lock two requests could each
    # start from the same stored set — a concurrent add of the same id then
    # hits the association's unique key, a concurrent remove deletes a row
    # the other already deleted, and a full set races a delta.
    await db.execute(select(DNSBlockList.id).where(DNSBlockList.id == list_id).with_for_update())
    bl = await _require_list(list_id, db)

    # Capture the pre-change affected groups so a de-assigned group also
    # re-renders (drops the blocklist). Read from the eager-loaded relationships
    # before we reassign them.
    old_group_ids = _blocklist_group_ids(bl)
    old_direct_group_ids = {g.id for g in bl.server_groups}
    old_view_ids = {v.id for v in bl.views}

    changed: list[str] = []
    if body.server_group_ids is not None:
        groups = list(
            (
                await db.execute(
                    select(DNSServerGroup).where(DNSServerGroup.id.in_(body.server_group_ids))
                )
            )
            .scalars()
            .all()
        )
        if len(groups) != len(set(body.server_group_ids)):
            raise HTTPException(status_code=404, detail="One or more server groups not found")
        # #1784 — only NEWLY assigned groups are refused, so a list already
        # applied to such a group can still be edited / de-assigned.
        for g in groups:
            if g.id not in old_group_ids and await technitium_api_scope.group_is_technitium_api(
                db, g.id
            ):
                raise technitium_api_scope.refusal(
                    f"blocklists are not applied to the Technitium server " f"(group {g.name!r})."
                )
        await _refuse_blocklist_inert_groups(db, {g.id for g in groups} - old_group_ids)
        await _refuse_rpz_options_off_bind9(db, bl, {g.id for g in groups} - old_group_ids)
        if {g.id for g in groups} != old_direct_group_ids:
            changed.append("server_group_ids")
        bl.server_groups = groups

    if body.add_server_group_ids or body.remove_server_group_ids:
        current = {g.id: g for g in bl.server_groups}
        remove = set(body.remove_server_group_ids or [])
        add_ids = [i for i in (body.add_server_group_ids or []) if i not in current]
        added = list(
            (await db.execute(select(DNSServerGroup).where(DNSServerGroup.id.in_(add_ids))))
            .scalars()
            .all()
        )
        if len(added) != len(set(add_ids)):
            raise HTTPException(status_code=404, detail="One or more server groups not found")
        for g in added:
            if g.id not in old_group_ids and await technitium_api_scope.group_is_technitium_api(
                db, g.id
            ):
                raise technitium_api_scope.refusal(
                    f"blocklists are not applied to the Technitium server (group {g.name!r})."
                )
            current[g.id] = g
        await _refuse_blocklist_inert_groups(db, {g.id for g in added} - old_group_ids)
        await _refuse_rpz_options_off_bind9(db, bl, {g.id for g in added} - old_group_ids)
        new_groups = [g for gid, g in current.items() if gid not in remove]
        if {g.id for g in new_groups} != old_direct_group_ids:
            changed.append("server_group_ids")
        bl.server_groups = new_groups

    if body.view_ids is not None:
        views = list(
            (await db.execute(select(DNSView).where(DNSView.id.in_(body.view_ids)))).scalars().all()
        )
        if len(views) != len(set(body.view_ids)):
            raise HTTPException(status_code=404, detail="One or more views not found")
        await _refuse_blocklist_inert_groups(
            db, {v.group_id for v in views if v.id not in old_view_ids} - old_group_ids
        )
        await _refuse_rpz_options_off_bind9(
            db, bl, {v.group_id for v in views if v.id not in old_view_ids} - old_group_ids
        )
        if {v.id for v in views} != old_view_ids:
            changed.append("view_ids")
        bl.views = views

    # #4042 — the view delta must run BEFORE the nothing-changed return below,
    # or a request carrying only view deltas answered 200 and persisted nothing.
    if body.add_view_ids or body.remove_view_ids:
        vcurrent = {v.id: v for v in bl.views}
        vremove = set(body.remove_view_ids or [])
        vadd_ids = [i for i in (body.add_view_ids or []) if i not in vcurrent]
        vadded = list(
            (await db.execute(select(DNSView).where(DNSView.id.in_(vadd_ids)))).scalars().all()
        )
        if len(vadded) != len(set(vadd_ids)):
            raise HTTPException(status_code=404, detail="One or more views not found")
        for v in vadded:
            vcurrent[v.id] = v
        await _refuse_blocklist_inert_groups(db, {v.group_id for v in vadded} - old_group_ids)
        await _refuse_rpz_options_off_bind9(db, bl, {v.group_id for v in vadded} - old_group_ids)
        new_views = [v for vid, v in vcurrent.items() if vid not in vremove]
        if {v.id for v in new_views} != old_view_ids:
            changed.append("view_ids")
        bl.views = new_views

    return bl, changed, old_group_ids


@router.put("/blocklists/{list_id}/assignments", response_model=BlockListResponse)
async def update_assignments(
    list_id: uuid.UUID,
    body: AssignmentUpdate,
    db: DB,
    current_user: SuperAdmin,
) -> BlockListResponse:
    bl, changed, old_group_ids = await _apply_assignments(db, list_id, body)
    if bl is None:
        return await _respond(db, await _require_list(list_id, db))
    if not changed:
        # #3738 — nothing stored changed: no audit row, no wake.
        return await _respond(db, bl)

    db.add(
        _audit(
            current_user,
            "update",
            "dns_blocklist_assignment",
            str(bl.id),
            bl.name,
            changed_fields=changed,
        )
    )
    await db.commit()
    reloaded = await _require_list(list_id, db)
    # Wake BOTH the old and new group sets so de-assigned groups re-render too.
    for gid in old_group_ids | _blocklist_group_ids(reloaded):
        collect_wake(dns_group_channel(gid))
    return await _respond(db, reloaded)


class BlockListEdit(BaseModel):
    """One edit of a list and its Applies-to scope, applied all or nothing (#5430)."""

    blocklist: BlockListUpdate = Field(default_factory=BlockListUpdate)
    assignments: AssignmentUpdate = Field(default_factory=AssignmentUpdate)


@router.put("/blocklists/{list_id}/edit", response_model=BlockListResponse)
async def edit_blocklist(
    list_id: uuid.UUID, body: BlockListEdit, db: DB, current_user: SuperAdmin
) -> BlockListResponse:
    """Update a list and its scope in ONE transaction (#5430).

    The dialog used to send the list, then its scope; a refused scope (a view
    another client deleted) left the list's changes stored. Any refusal here
    rolls the whole edit back, and no audit row is written for it.
    """
    try:
        bl, resync_for_syntax, changed_fields = await _apply_list_update(
            db, list_id, body.blocklist
        )
        _, changed, old_group_ids = await _apply_assignments(db, list_id, body.assignments)
    except HTTPException:
        await db.rollback()
        raise
    if changed_fields:
        db.add(
            _audit(
                current_user,
                "update",
                "dns_blocklist",
                str(bl.id),
                bl.name,
                changed_fields=changed_fields,
            )
        )
    if changed:
        db.add(
            _audit(
                current_user,
                "update",
                "dns_blocklist_assignment",
                str(bl.id),
                bl.name,
                changed_fields=changed,
            )
        )
    await db.commit()
    reloaded = await _require_list(list_id, db)
    for gid in old_group_ids | _blocklist_group_ids(reloaded):
        collect_wake(dns_group_channel(gid))
    _wake_blocklist_groups(reloaded)
    if resync_for_syntax:
        _enqueue_initial_refresh(reloaded)
    return await _respond(db, reloaded)


# ── Entries ────────────────────────────────────────────────────────────────


@router.get("/blocklists/{list_id}/entries", response_model=EntryPage)
async def list_entries(
    list_id: uuid.UUID,
    db: DB,
    _: CurrentUser,
    q: str | None = None,
    limit: int = 100,
    offset: int = 0,
) -> EntryPage:
    await _require_list(list_id, db)
    stmt = select(DNSBlockListEntry).where(DNSBlockListEntry.list_id == list_id)
    if q:
        stmt = stmt.where(DNSBlockListEntry.domain.ilike(f"%{q.lower()}%"))
    # COUNT in the database; never hydrate every matching entry (#1724).
    total = (
        await db.execute(select(func.count()).select_from(stmt.order_by(None).subquery()))
    ).scalar_one()
    items_result = await db.execute(
        stmt.order_by(DNSBlockListEntry.domain, DNSBlockListEntry.id).limit(limit).offset(offset)
    )
    return EntryPage(
        total=total,
        items=[EntryResponse.model_validate(e) for e in items_result.scalars().all()],
    )


@router.post(
    "/blocklists/{list_id}/entries",
    response_model=EntryResponse,
    status_code=201,
)
async def add_entry(
    list_id: uuid.UUID, body: EntryCreate, db: DB, current_user: CurrentUser
) -> EntryResponse:
    bl = await _require_list(list_id, db)
    domain = _clean_domain(body.domain)

    existing = await db.execute(
        select(DNSBlockListEntry).where(
            DNSBlockListEntry.list_id == list_id, DNSBlockListEntry.domain == domain
        )
    )
    if existing.scalar_one_or_none():
        raise HTTPException(status_code=409, detail="Domain already in this blocklist")

    entry = DNSBlockListEntry(
        list_id=list_id,
        domain=domain,
        entry_type=body.entry_type,
        target=body.target,
        source="manual",
        is_wildcard=body.is_wildcard,
        reason=body.reason,
    )
    db.add(entry)
    await db.flush()  # column-default id must exist before the audit row reads it (#2006)
    bl.entry_count = bl.entry_count + 1
    db.add(
        _audit(
            current_user,
            "create",
            "dns_blocklist_entry",
            str(entry.id),
            f"{domain} ({bl.name})",
        )
    )
    await db.commit()
    await db.refresh(entry)
    _wake_blocklist_groups(bl)
    return EntryResponse.model_validate(entry)


@router.post(
    "/blocklists/{list_id}/entries/bulk",
    response_model=BulkAddResponse,
)
async def bulk_add_entries(
    list_id: uuid.UUID,
    body: BulkAddRequest,
    db: DB,
    current_user: CurrentUser,
) -> BulkAddResponse:
    bl = await _require_list(list_id, db)

    # Dedupe submitted domains + validate
    incoming = dedupe_domains(body.domains)

    # Ask only about the incoming domains — never read the whole list (#1724).
    existing: set[str] = set()
    for i in range(0, len(incoming), 5000):
        chunk = incoming[i : i + 5000]
        existing.update(
            (
                await db.execute(
                    select(DNSBlockListEntry.domain).where(
                        DNSBlockListEntry.list_id == list_id,
                        DNSBlockListEntry.domain.in_(chunk),
                    )
                )
            )
            .scalars()
            .all()
        )

    added = 0
    skipped = 0
    for d in incoming:
        if d in existing:
            skipped += 1
            continue
        db.add(
            DNSBlockListEntry(
                list_id=list_id,
                domain=d,
                entry_type=body.entry_type,
                target=body.target,
                source="manual",
                is_wildcard=body.is_wildcard,
            )
        )
        existing.add(d)
        added += 1

    # Non-canonical / duplicate inputs that got filtered by dedupe:
    skipped += max(0, len(body.domains) - len(incoming))

    bl.entry_count = bl.entry_count + added
    db.add(
        _audit(
            current_user,
            "bulk_create",
            "dns_blocklist_entry",
            str(list_id),
            f"{added} added to {bl.name}",
        )
    )
    await db.commit()
    if added:
        _wake_blocklist_groups(bl)
    return BulkAddResponse(added=added, skipped=skipped, total=len(body.domains))


@router.put(
    "/blocklists/{list_id}/entries/{entry_id}",
    response_model=EntryResponse,
)
async def update_entry(
    list_id: uuid.UUID,
    entry_id: uuid.UUID,
    body: EntryUpdate,
    db: DB,
    current_user: CurrentUser,
) -> EntryResponse:
    bl = await _require_list(list_id, db)
    result = await db.execute(
        select(DNSBlockListEntry).where(
            DNSBlockListEntry.id == entry_id, DNSBlockListEntry.list_id == list_id
        )
    )
    entry = result.scalar_one_or_none()
    if not entry:
        raise HTTPException(status_code=404, detail="Entry not found")
    # Editing is only meaningful for manual entries; feed-sourced entries are
    # overwritten on the next refresh so silent edits would be lost.
    if entry.source != "manual":
        raise HTTPException(
            status_code=409,
            detail="Only manual entries can be edited; feed-sourced entries are refreshed from source.",
        )
    # #1563 — explicit null clears target; null for a NOT NULL column is a 422.
    changes = resolve_update_changes(
        body,
        clearable={"target"},
        non_nullable={"domain", "entry_type", "is_wildcard", "reason"},
    )
    if "domain" in changes:
        domain = changes["domain"].strip().lower().strip(".")
        # An edit of another field sends the name unchanged; a row stored
        # before #6418 must still take it.
        if domain != entry.domain:
            domain = _clean_domain(changes["domain"])
        if domain != entry.domain:
            dup = await db.execute(
                select(DNSBlockListEntry).where(
                    DNSBlockListEntry.list_id == list_id,
                    DNSBlockListEntry.domain == domain,
                    DNSBlockListEntry.id != entry_id,
                )
            )
            if dup.scalar_one_or_none():
                raise HTTPException(status_code=409, detail="Domain already in this blocklist")
        changes["domain"] = domain
    if "entry_type" in changes or "target" in changes:
        try:
            checked = _check_redirect_target(
                changes.get("entry_type", entry.entry_type),
                changes["target"] if "target" in changes else entry.target,
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        if "target" in changes and changes["target"] is not None:
            changes["target"] = checked
    for k, v in changes.items():
        setattr(entry, k, v)
    db.add(
        _audit(
            current_user,
            "update",
            "dns_blocklist_entry",
            str(entry.id),
            f"{entry.domain} ({bl.name})",
        )
    )
    await db.commit()
    await db.refresh(entry)
    _wake_blocklist_groups(bl)
    return EntryResponse.model_validate(entry)


@router.delete("/blocklists/{list_id}/entries/{entry_id}", status_code=204)
async def delete_entry(
    list_id: uuid.UUID,
    entry_id: uuid.UUID,
    db: DB,
    current_user: CurrentUser,
) -> None:
    bl = await _require_list(list_id, db)
    result = await db.execute(
        select(DNSBlockListEntry).where(
            DNSBlockListEntry.id == entry_id, DNSBlockListEntry.list_id == list_id
        )
    )
    entry = result.scalar_one_or_none()
    if not entry:
        raise HTTPException(status_code=404, detail="Entry not found")

    db.add(
        _audit(
            current_user,
            "delete",
            "dns_blocklist_entry",
            str(entry.id),
            f"{entry.domain} ({bl.name})",
        )
    )
    await db.delete(entry)
    bl.entry_count = max(0, bl.entry_count - 1)
    await db.commit()
    _wake_blocklist_groups(bl)


# ── Exceptions ─────────────────────────────────────────────────────────────


@router.get("/blocklists/{list_id}/exceptions", response_model=list[ExceptionResponse])
async def list_exceptions(
    list_id: uuid.UUID, db: DB, _: CurrentUser
) -> list[DNSBlockListException]:
    await _require_list(list_id, db)
    result = await db.execute(
        select(DNSBlockListException)
        .where(DNSBlockListException.list_id == list_id)
        .order_by(DNSBlockListException.domain)
    )
    return list(result.scalars().all())


@router.post(
    "/blocklists/{list_id}/exceptions",
    response_model=ExceptionResponse,
    status_code=201,
)
async def add_exception(
    list_id: uuid.UUID,
    body: ExceptionCreate,
    db: DB,
    current_user: CurrentUser,
) -> DNSBlockListException:
    bl = await _require_list(list_id, db)
    domain = _clean_domain(body.domain, exception=True)

    existing = await db.execute(
        select(DNSBlockListException).where(
            DNSBlockListException.list_id == list_id,
            DNSBlockListException.domain == domain,
        )
    )
    prior = existing.scalar_one_or_none()
    if prior is not None and prior.source != "feed":
        raise HTTPException(status_code=409, detail="Exception already exists")

    if prior is not None:
        # The feed already excepts this name (#2123). Adding it by hand makes
        # it the operator's: a feed row is removed by the next refresh that
        # no longer lists it, which would silently undo what was just asked.
        ex = prior
        ex.source = "manual"
        ex.reason = body.reason
        ex.created_by_user_id = current_user.id
    else:
        ex = DNSBlockListException(
            list_id=list_id,
            domain=domain,
            reason=body.reason,
            created_by_user_id=current_user.id,
        )
        db.add(ex)
    await db.flush()  # column-default id must exist before the audit row reads it (#2006)
    db.add(
        _audit(
            current_user,
            "create",
            "dns_blocklist_exception",
            str(ex.id),
            f"{domain} ({bl.name})",
        )
    )
    await db.commit()
    await db.refresh(ex)
    _wake_blocklist_groups(bl)
    return ex


@router.put(
    "/blocklists/{list_id}/exceptions/{exception_id}",
    response_model=ExceptionResponse,
)
async def update_exception(
    list_id: uuid.UUID,
    exception_id: uuid.UUID,
    body: ExceptionUpdate,
    db: DB,
    current_user: CurrentUser,
) -> DNSBlockListException:
    bl = await _require_list(list_id, db)
    result = await db.execute(
        select(DNSBlockListException).where(
            DNSBlockListException.id == exception_id,
            DNSBlockListException.list_id == list_id,
        )
    )
    ex = result.scalar_one_or_none()
    if not ex:
        raise HTTPException(status_code=404, detail="Exception not found")
    changes = body.model_dump(exclude_none=True)
    if "domain" in changes:
        domain = changes["domain"].strip().lower().strip(".")
        if domain != ex.domain:
            domain = _clean_domain(changes["domain"], exception=True)
        if domain != ex.domain:
            dup = await db.execute(
                select(DNSBlockListException).where(
                    DNSBlockListException.list_id == list_id,
                    DNSBlockListException.domain == domain,
                    DNSBlockListException.id != exception_id,
                )
            )
            if dup.scalar_one_or_none():
                raise HTTPException(status_code=409, detail="Exception already exists")
        changes["domain"] = domain
    for k, v in changes.items():
        setattr(ex, k, v)
    if changes:
        # An edited feed row is the operator's from now on (#2123): a refresh
        # removes any feed row the feed no longer lists, which would drop
        # an edit — a renamed row always — at the next sync.
        ex.source = "manual"
    db.add(
        _audit(
            current_user,
            "update",
            "dns_blocklist_exception",
            str(ex.id),
            f"{ex.domain} ({bl.name})",
        )
    )
    await db.commit()
    await db.refresh(ex)
    _wake_blocklist_groups(bl)
    return ex


@router.delete("/blocklists/{list_id}/exceptions/{exception_id}", status_code=204)
async def delete_exception(
    list_id: uuid.UUID,
    exception_id: uuid.UUID,
    db: DB,
    current_user: CurrentUser,
) -> None:
    bl = await _require_list(list_id, db)
    result = await db.execute(
        select(DNSBlockListException).where(
            DNSBlockListException.id == exception_id,
            DNSBlockListException.list_id == list_id,
        )
    )
    ex = result.scalar_one_or_none()
    if not ex:
        raise HTTPException(status_code=404, detail="Exception not found")
    db.add(
        _audit(
            current_user,
            "delete",
            "dns_blocklist_exception",
            str(ex.id),
            f"{ex.domain} ({bl.name})",
        )
    )
    await db.delete(ex)
    await db.commit()
    _wake_blocklist_groups(bl)


# ── Feed refresh ───────────────────────────────────────────────────────────


@router.post("/blocklists/{list_id}/refresh", response_model=RefreshResponse)
async def refresh_blocklist(
    list_id: uuid.UUID, db: DB, current_user: SuperAdmin
) -> RefreshResponse:
    bl = await _require_list(list_id, db)
    if not bl.feed_url:
        raise HTTPException(
            status_code=422,
            detail="Blocklist has no feed_url — cannot refresh from feed",
        )
    # Lazy import so tests can run without broker connectivity
    from app.tasks.dns import refresh_blocklist_feed

    task_id: str | None = None
    try:
        result = await dispatch(refresh_blocklist_feed, str(bl.id))
        task_id = result.id
    except Exception as e:  # noqa: BLE001
        logger.warning("blocklist_refresh_enqueue_failed", list_id=str(bl.id), error=str(e))

    db.add(
        _audit(
            current_user,
            "refresh",
            "dns_blocklist",
            str(bl.id),
            bl.name,
        )
    )
    await db.commit()
    # Advisory wake on enqueue. The feed fetch + entry rewrite happens in the
    # Celery worker (`refresh_blocklist_feed`), which publishes its own wake
    # after committing the new entries; this just nudges the parked poll so a
    # no-change refresh still converges promptly.
    _wake_blocklist_groups(bl)
    return RefreshResponse(list_id=bl.id, task_id=task_id, status="queued")


# ── Effective list (backend-neutral; consumed by DNS driver in Wave 2) ─────


@router.get(
    "/blocklists/effective/view/{view_id}",
    response_model=EffectiveBlocklistResponse,
)
async def effective_for_view(
    view_id: uuid.UUID, db: DB, _: CurrentUser
) -> EffectiveBlocklistResponse:
    eff = await build_effective_for_view(db, view_id)
    return EffectiveBlocklistResponse(
        scope=eff.scope,
        scope_id=eff.scope_id,
        entries=[
            EffectiveEntryResponse.model_validate(e, from_attributes=True) for e in eff.entries
        ],
        exceptions=sorted(eff.exceptions),
        lists=eff.lists,
    )


@router.get(
    "/blocklists/effective/group/{group_id}",
    response_model=EffectiveBlocklistResponse,
)
async def effective_for_group(
    group_id: uuid.UUID, db: DB, _: CurrentUser
) -> EffectiveBlocklistResponse:
    eff = await build_effective_for_group(db, group_id)
    return EffectiveBlocklistResponse(
        scope=eff.scope,
        scope_id=eff.scope_id,
        entries=[
            EffectiveEntryResponse.model_validate(e, from_attributes=True) for e in eff.entries
        ],
        exceptions=sorted(eff.exceptions),
        lists=eff.lists,
    )
