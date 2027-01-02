"""Per-service content filtering (#3298): catalog fetch, translation, sync.

The per-service domain lists are AdGuard's HostlistsRegistry
``services.json`` (GPL-3.0). It is fetched AT RUNTIME by an install whose
operator turned the feed on (``DNSContentFilterCatalog.enabled``, default off,
documented in docs/PRIVACY.md) and cached in the database. It is never bundled
in the repository, which is Apache-2.0; nothing here carries a service's
domain list.

Shape of the feed: ``{"blocked_services": [{"id", "name", "group", "rules":
["||example.com^", ...], "icon_svg"}]}``. Each service's rules are adblock
syntax, so they go through the same parser an adblock-format blocklist feed
does (:func:`parse_feed_detailed`) and inherit its rules about what DNS can
and cannot say: ``||name^`` is the name and every subdomain, ``|name^`` the
name alone, and a rule carrying a modifier DNS cannot express, a regex, a
mid-name ``*`` or a path is skipped and COUNTED, never guessed at. The icon
is not stored.

A selected service becomes ``source = "service"`` entries on an ordinary
blocklist; :func:`sync_list_services` keeps them equal to what the cached
catalog says, so a domain added or removed upstream follows the next refresh.
A refresh that fails (feed unreachable, wrong shape) changes nothing but the
``last_*`` status columns: the cache and every entry stay as they were.
"""

from __future__ import annotations

import json
import re
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

import httpx
import structlog
from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.core.safe_fetch import (
    FetchRefusedError,
    describe_fetch_error,
    safe_get_text,
)
from app.models.dns import (
    DNSBlockList,
    DNSBlockListEntry,
    DNSContentFilterCatalog,
    DNSContentFilterSelection,
)
from app.services.dns_blocklist_parse import parse_feed_detailed

logger = structlog.get_logger(__name__)

#: Upstream location of the services feed. Fetched only when the operator has
#: enabled the feed; listed in docs/PRIVACY.md.
SERVICES_FEED_URL = "https://adguardteam.github.io/HostlistsRegistry/assets/services.json"
#: The real file is ~260 KB; anything far past that is not it.
MAX_FEED_BYTES = 8 * 1024 * 1024

_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_\-]{0,99}$")
ENTRY_SOURCE = "service"


class CatalogRefused(Exception):
    """The fetched body is not a usable services catalog."""


def parse_services(body: str) -> list[dict[str, Any]]:
    """Translate a ``services.json`` body into the cached catalog shape.

    Raises :class:`CatalogRefused` when the body is not the expected document
    or yields no service, so a bad answer can never replace a good cache.
    """
    if len(body) > MAX_FEED_BYTES:
        raise CatalogRefused("services feed is larger than expected")
    try:
        doc = json.loads(body)
    except ValueError as e:
        raise CatalogRefused("services feed is not valid JSON") from e
    raw = doc.get("blocked_services") if isinstance(doc, dict) else None
    if not isinstance(raw, list):
        raise CatalogRefused("services feed has no blocked_services list")

    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in raw:
        if not isinstance(item, dict):
            continue
        sid, name, rules = item.get("id"), item.get("name"), item.get("rules")
        if not isinstance(sid, str) or not _ID_RE.match(sid) or sid in seen:
            continue
        if not isinstance(name, str) or not name.strip() or not isinstance(rules, list):
            continue
        group = item.get("group")
        parsed = parse_feed_detailed(
            "\n".join(r for r in rules if isinstance(r, str)),
            "adblock",
        )
        skipped = parsed.skipped.as_dict() if parsed.skipped else {}
        skipped = {k: v for k, v in skipped.items() if v}
        if parsed.format_mismatch:
            skipped["format_mismatch"] = 1
        if parsed.exceptions:
            # A service's own ``@@`` allow rules are not carried over.
            skipped["exceptions_ignored"] = len(parsed.exceptions)
        seen.add(sid)
        out.append(
            {
                "id": sid,
                "name": name.strip()[:200],
                "group": (
                    group.strip()[:60] if isinstance(group, str) and group.strip() else "other"
                ),
                "domains": sorted(parsed.domains),
                "literals": sorted(parsed.literal_domains),
                "skipped": skipped,
            }
        )
    if not out:
        raise CatalogRefused("services feed contained no usable service")
    return out


async def get_catalog_row(db: AsyncSession) -> DNSContentFilterCatalog:
    row = await db.get(DNSContentFilterCatalog, 1)
    if row is None:
        row = DNSContentFilterCatalog(id=1, enabled=False)
        db.add(row)
        await db.flush()
    return row


def catalog_services(row: DNSContentFilterCatalog) -> dict[str, dict[str, Any]]:
    return {s["id"]: s for s in (row.services or [])}


@dataclass
class SyncResult:
    added: int = 0
    removed: int = 0
    updated: int = 0
    #: Names a manual or feed entry already holds on the list, left alone.
    conflicts: int = 0
    group_ids: set[uuid.UUID] = field(default_factory=set)

    @property
    def changed(self) -> bool:
        return bool(self.added or self.removed or self.updated)


async def sync_list_services(
    db: AsyncSession, bl: DNSBlockList, catalog: dict[str, dict[str, Any]]
) -> SyncResult:
    """Make ``bl``'s ``source = "service"`` entries match its selections.

    The caller commits. A selected service the catalog no longer carries keeps
    the entries it owns (the last known list) rather than silently unblocking.
    """
    selected = set(
        (
            await db.execute(
                select(DNSContentFilterSelection.service_id).where(
                    DNSContentFilterSelection.list_id == bl.id
                )
            )
        )
        .scalars()
        .all()
    )
    gone = {s for s in selected if s not in catalog}

    desired: dict[str, tuple[bool, set[str]]] = {}
    for sid in sorted(selected - gone):
        svc = catalog[sid]
        for domain, wildcard in [(d, True) for d in svc["domains"]] + [
            (d, False) for d in svc["literals"]
        ]:
            prev = desired.get(domain)
            desired[domain] = (
                (wildcard or (prev[0] if prev else False)),
                (prev[1] if prev else set()) | {sid},
            )

    existing = (
        (await db.execute(select(DNSBlockListEntry).where(DNSBlockListEntry.list_id == bl.id)))
        .scalars()
        .all()
    )
    result = SyncResult()
    held = {e.domain for e in existing if e.source != ENTRY_SOURCE}
    for e in existing:
        if e.source != ENTRY_SOURCE:
            continue
        owners = set((e.source_line or "").split(","))
        want = desired.get(e.domain)
        if want is None:
            if owners & gone:
                continue  # owned by a service upstream dropped: keep last known
            await db.delete(e)
            result.removed += 1
            continue
        line = ",".join(sorted(want[1]))
        if e.is_wildcard != want[0] or e.source_line != line:
            e.is_wildcard = want[0]
            e.source_line = line
            result.updated += 1
        desired.pop(e.domain)
    for domain, (wildcard, owners) in sorted(desired.items()):
        if domain in held:
            result.conflicts += 1
            continue
        db.add(
            DNSBlockListEntry(
                list_id=bl.id,
                domain=domain,
                entry_type="block",
                source=ENTRY_SOURCE,
                is_wildcard=wildcard,
                source_line=",".join(sorted(owners)),
                reason="Content-filter service",
            )
        )
        result.added += 1
    await db.flush()
    bl.entry_count = int(
        await db.scalar(
            select(func.count())
            .select_from(DNSBlockListEntry)
            .where(DNSBlockListEntry.list_id == bl.id)
        )
        or 0
    )
    result.group_ids = {g.id for g in bl.server_groups} | {v.group_id for v in bl.views}
    if result.changed:
        # Worker processes do not import the ORM bundle-dirty listener.
        from app.services.dns.bundle_dirty import mark_bundles_dirty  # noqa: PLC0415

        await mark_bundles_dirty(db, everyone=True)
    return result


async def drop_selection(db: AsyncSession, list_id: uuid.UUID) -> None:
    await db.execute(
        delete(DNSContentFilterSelection).where(DNSContentFilterSelection.list_id == list_id)
    )


@dataclass
class RefreshOutcome:
    status: str  # success | error | disabled
    error: str | None = None
    service_count: int = 0
    lists_changed: int = 0
    group_ids: set[uuid.UUID] = field(default_factory=set)


async def refresh_catalog(
    db: AsyncSession, *, transport: httpx.AsyncBaseTransport | None = None
) -> RefreshOutcome:
    """Fetch the feed, replace the cache, and re-sync every list using it.

    Commits. On any failure only the ``last_*`` status columns change.
    """
    row = await get_catalog_row(db)
    if not row.enabled:
        return RefreshOutcome(status="disabled")
    row.last_attempt_at = datetime.now(UTC)
    try:
        body = await safe_get_text(
            SERVICES_FEED_URL,
            label="dns_content_filter_services",
            timeout=30,
            refuse_html=True,
            max_bytes=MAX_FEED_BYTES,
            same_host_redirects=True,
            transport=transport,
        )
        services = parse_services(body)
    except CatalogRefused as e:
        return await _fail(db, row, f"Feed refused: {e}")
    except FetchRefusedError as e:
        return await _fail(db, row, f"Fetch refused: {e}")
    except (httpx.HTTPError, OSError) as e:
        return await _fail(db, row, f"Fetch failed: {describe_fetch_error(e)}")

    row.services = services
    row.fetched_at = row.last_attempt_at
    row.last_status = "success"
    row.last_error = None
    catalog = {s["id"]: s for s in services}
    lists = (
        (
            await db.execute(
                select(DNSBlockList)
                .where(DNSBlockList.id.in_(select(DNSContentFilterSelection.list_id).distinct()))
                .options(selectinload(DNSBlockList.server_groups), selectinload(DNSBlockList.views))
            )
        )
        .scalars()
        .all()
    )
    out = RefreshOutcome(status="success", service_count=len(services))
    for bl in lists:
        res = await sync_list_services(db, bl, catalog)
        if res.changed:
            out.lists_changed += 1
            out.group_ids |= res.group_ids
    await db.commit()
    return out


async def _fail(db: AsyncSession, row: DNSContentFilterCatalog, error: str) -> RefreshOutcome:
    row.last_status = "error"
    row.last_error = error
    await db.commit()
    logger.warning("content_filter_refresh_failed", error=error)
    return RefreshOutcome(status="error", error=error)
