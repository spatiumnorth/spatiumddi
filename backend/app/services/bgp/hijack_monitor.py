"""BGP prefix-hijack evaluation core (issue #527).

Pure, side-effect-scoped helpers shared by BOTH delivery mechanisms:

* the periodic RIPEstat poll (``app.tasks.bgp_hijack_poll``) — the
  reliable source of truth that works on any standard Celery
  deployment; and
* the optional RIS Live WebSocket consumer
  (``app.services.bgp.ris_live``) — the real-time upgrade, gated behind
  ``settings.bgp_ris_live_enabled`` and default OFF.

Keeping the evaluation logic here (rather than in the task) means the
origin-mismatch + RPKI-validity + latch semantics are identical no
matter which mechanism observed the announcement.

RPKI status semantics (reusing the ROA data already pulled by
``app.tasks.rpki_roa_refresh``):

* ``invalid`` — a ROA covers ``observed_prefix`` but does NOT authorise
  ``observed_origin`` (wrong origin AS, or the announced length exceeds
  the ROA ``max_length``). Highest confidence it's a hijack →
  ``critical``.
* ``unknown`` — no ROA covers the prefix at all. Still a mismatch
  against our expected origin, but RPKI can't confirm → ``warning``.
* ``valid`` — a ROA authorises ``observed_origin`` for the prefix. This
  is legitimate multi-origin (anycast / migration), NOT a hijack — we
  never open a detection for it.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable, Sequence
from datetime import datetime, timedelta
from typing import Any, NamedTuple

import structlog
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.asn import ASN, ASNRpkiRoa
from app.models.bgp_monitor import BGPHijackDetection, BGPTrackedPrefix

logger = structlog.get_logger(__name__)

# ``prefix_hijack`` — someone else announcing our EXACT tracked CIDR.
# ``more_specific`` — an unexpected origin announcing a more-specific
# slice of our tracked prefix (classic sub-prefix hijack; wins BGP
# longest-match).
KIND_PREFIX_HIJACK = "prefix_hijack"
KIND_MORE_SPECIFIC = "more_specific"

RPKI_INVALID = "invalid"
RPKI_UNKNOWN = "unknown"
RPKI_VALID = "valid"

# How long an announcement must be absent before we resolve its
# detection. Comfortably larger than one poll interval so a single
# missed RIPEstat sample doesn't flap the alert.
DEFAULT_DELIST_WINDOW = timedelta(hours=12)

# The monitor says what is announced now, so it takes no answer from the
# process's memory that is older than this (#6993). Not zero: two presses of
# "Check BGP now" in a row are one question to RIPEstat.
MAX_ANSWER_AGE_SECONDS = 5 * 60

# RIPEstat sends at most this many more-specific prefixes of one prefix, and
# does not say that it has left some out.
RELATED_PREFIXES_CAP = 1000

# Defensive per-pass caps so a badly-configured (huge) tracked-prefix
# set can't fan out to thousands of external calls / detection rows.
MAX_PREFIXES_PER_ASN = 256


def _parse_net(value: str | None) -> ipaddress._BaseNetwork | None:
    if not value:
        return None
    try:
        return ipaddress.ip_network(str(value), strict=False)
    except ValueError:
        return None


def severity_for_rpki(status: str) -> str:
    """Per-detection severity override. ``invalid`` is the strongest
    signal (a valid ROA actively contradicts the announcement)."""
    return "critical" if status == RPKI_INVALID else "warning"


async def derive_rpki_status(
    db: AsyncSession,
    observed_prefix: str,
    observed_origin: int,
) -> str:
    """Classify an observed announcement against the ROA table.

    Walks every ROA whose prefix *covers* ``observed_prefix`` (supernet
    or equal). If one authorises ``observed_origin`` within its
    ``max_length`` → ``valid``. If ROAs cover the prefix but none
    authorise the origin → ``invalid``. No covering ROA → ``unknown``.

    We join ROA → ASN to recover the authorised origin AS number
    (``asn.number``); the ROA row itself only carries ``asn_id``.
    """
    obs = _parse_net(observed_prefix)
    if obs is None:
        return RPKI_UNKNOWN

    rows = (
        await db.execute(
            select(ASNRpkiRoa, ASN.number).join(ASN, ASNRpkiRoa.asn_id == ASN.id)
            # Only ROAs whose prefix COVERS (is a supernet of, or equals)
            # the observed prefix. Pushes the covering filter into Postgres
            # via the cidr ``>>=`` operator instead of full-scanning the
            # whole ROA table on every call (once per unexpected origin per
            # prefix per pass). Different address families never contain
            # each other, so ``>>=`` also does the version filter for free.
            # The Python supernet re-check below stays as a defensive belt
            # so behaviour is byte-identical to the prior full-scan.
            .where(ASNRpkiRoa.prefix.op(">>=")(str(obs)))
        )
    ).all()

    covering = False
    for roa, roa_asn_number in rows:
        roa_net = _parse_net(str(roa.prefix))
        if roa_net is None or roa_net.version != obs.version:
            continue
        # ``supernet_of`` (equal or looser) — the ROA prefix must
        # contain the observed prefix.
        try:
            contains = roa_net.supernet_of(obs)  # type: ignore[arg-type]
        except (TypeError, ValueError):
            contains = False
        if not contains:
            continue
        covering = True
        # A ROA authorises the announcement iff the origin matches AND
        # the announced length is within ``max_length``.
        if int(roa_asn_number) == int(observed_origin) and obs.prefixlen <= int(roa.max_length):
            return RPKI_VALID

    return RPKI_INVALID if covering else RPKI_UNKNOWN


async def derive_rpki_status_batch(
    db: AsyncSession,
    pairs: Iterable[tuple[str, int]],
) -> dict[tuple[str, int], str]:
    """Classify many ``(prefix, origin)`` announcements in ONE ROA load.

    ``derive_rpki_status`` issues one covering-ROA query per call; a pushed
    BGP RIB snapshot has thousands of distinct announcements, so calling it
    per-prefix means thousands of serial round-trips inside the ingest
    transaction. This loads the ROA table once and matches every pair in
    memory with byte-identical semantics to the single-shot function.
    """
    wanted = {(str(p), int(o)) for p, o in pairs}
    if not wanted:
        return {}

    rows = (
        await db.execute(
            select(ASNRpkiRoa.prefix, ASNRpkiRoa.max_length, ASN.number).join(
                ASN, ASNRpkiRoa.asn_id == ASN.id
            )
        )
    ).all()
    # Pre-parse the ROA set once.
    roas: list[tuple[Any, int, int]] = []
    for roa_prefix, max_length, asn_number in rows:
        net = _parse_net(str(roa_prefix))
        if net is None:
            continue
        roas.append((net, int(asn_number), int(max_length)))

    out: dict[tuple[str, int], str] = {}
    for prefix, origin in wanted:
        obs = _parse_net(prefix)
        if obs is None:
            out[(prefix, origin)] = RPKI_UNKNOWN
            continue
        covering = False
        status = RPKI_UNKNOWN
        for net, roa_origin, max_length in roas:
            if net.version != obs.version:
                continue
            try:
                contains = net.supernet_of(obs)  # type: ignore[arg-type]
            except (TypeError, ValueError):
                contains = False
            if not contains:
                continue
            covering = True
            if roa_origin == origin and obs.prefixlen <= max_length:
                status = RPKI_VALID
                break
        if status != RPKI_VALID:
            status = RPKI_INVALID if covering else RPKI_UNKNOWN
        out[(prefix, origin)] = status
    return out


def expected_origin_set(tracked: BGPTrackedPrefix) -> set[int]:
    """The origins that may legitimately announce this prefix — the
    tracked AS's own number plus any operator-allowlisted extras."""
    allowed: set[int] = {int(tracked.expected_origin_asn)}
    for extra in tracked.allowed_origins or []:
        try:
            allowed.add(int(extra))
        except (TypeError, ValueError):
            continue
    return allowed


async def record_detection(
    db: AsyncSession,
    *,
    tracked: BGPTrackedPrefix,
    observed_prefix: str,
    observed_origin: int,
    detection_kind: str,
    rpki_status: str,
    now: datetime,
    source: str = "ripestat_poll",
    detail: dict[str, Any] | None = None,
) -> tuple[BGPHijackDetection, bool]:
    """Upsert the open detection for this ``(asn, observed_prefix,
    observed_origin, kind)`` tuple. Returns ``(row, opened)`` where
    ``opened`` is True only on first observation.

    This is the dedup/latch chokepoint: while an announcement persists
    we bump ``last_seen_at`` on the same row so the alert evaluator sees
    one stable subject; the row resolves via
    :func:`resolve_stale_detections` once an answer shows it is gone.
    """
    existing = await db.scalar(
        select(BGPHijackDetection).where(
            BGPHijackDetection.asn_id == tracked.asn_id,
            BGPHijackDetection.observed_prefix == observed_prefix,
            BGPHijackDetection.observed_origin_asn == observed_origin,
            BGPHijackDetection.detection_kind == detection_kind,
            BGPHijackDetection.resolved_at.is_(None),
        )
    )
    severity = severity_for_rpki(rpki_status)
    if existing is not None:
        existing.last_seen_at = now
        existing.rpki_status = rpki_status
        existing.severity = severity
        if detail is not None:
            existing.detail = detail
        # A re-observation via RIS Live on a poll-opened row (or vice
        # versa) keeps the earliest source label.
        return existing, False

    row = BGPHijackDetection(
        tracked_prefix_id=tracked.id,
        asn_id=tracked.asn_id,
        tracked_prefix=str(tracked.prefix),
        observed_prefix=observed_prefix,
        expected_origin_asn=int(tracked.expected_origin_asn),
        observed_origin_asn=int(observed_origin),
        detection_kind=detection_kind,
        rpki_status=rpki_status,
        severity=severity,
        source=source,
        first_seen_at=now,
        last_seen_at=now,
        detail=detail,
    )
    db.add(row)
    await db.flush()
    return row, True


async def open_detections(
    db: AsyncSession, tracked: BGPTrackedPrefix
) -> Sequence[BGPHijackDetection]:
    """The unresolved detections of one tracked prefix, acknowledged or not.

    Found by the prefix they name: ``tracked_prefix_id`` is NULL when the
    tracked row was deleted and made again."""
    return (
        (
            await db.execute(
                select(BGPHijackDetection).where(
                    BGPHijackDetection.asn_id == tracked.asn_id,
                    BGPHijackDetection.tracked_prefix == str(tracked.prefix),
                    BGPHijackDetection.resolved_at.is_(None),
                )
            )
        )
        .scalars()
        .all()
    )


async def resolve_stale_detections(
    db: AsyncSession,
    tracked: BGPTrackedPrefix,
    *,
    answered: set[str],
    now: datetime,
    delist_window: timedelta = DEFAULT_DELIST_WINDOW,
) -> int:
    """Resolve the open detections of ``tracked`` that an answer shows to be
    over: not re-observed within ``delist_window``. Returns the resolved
    count. Mirrors the latch-and-auto-resolve behaviour of the
    ``domain_*`` / ``circuit_*`` alert rules.

    ``answered`` holds the kinds RIPEstat has just answered for, about this
    prefix. A detection of another kind or of another prefix was not looked
    at, so its age says nothing and it stays open (#6993): closing it would
    clear the alert of a hijack that goes on.
    """
    cutoff = now - delist_window
    resolved = 0
    for row in await open_detections(db, tracked):
        if row.detection_kind in answered and row.last_seen_at < cutoff:
            row.resolved_at = now
            resolved += 1
    return resolved


async def evaluate_tracked_prefix(
    db: AsyncSession,
    tracked: BGPTrackedPrefix,
    *,
    now: datetime,
    source: str = "ripestat_poll",
) -> dict[str, Any] | None:
    """Fetch the current announcements of one tracked prefix, record
    detections for every unexpected origin, and resolve those whose
    announcement is gone.

    * Exact-prefix origins come from RIPEstat ``prefix-overview``.
    * More-specific sub-prefixes come from RIPEstat ``related-prefixes``.

    A question that got no answer changes nothing (#6993). Returns a
    per-prefix summary for the caller's counters + audit; ``unavailable``
    when either question got none. ``None``: somebody stopped tracking the
    prefix while RIPEstat was asked.

    The row is locked from the answers on, so commit before the next prefix.
    """
    # Late import so the service module doesn't hard-depend on httpx at
    # import time (keeps the alert evaluator import light).
    from app.services.bgp import (  # noqa: PLC0415
        fetch_prefix_overview,
        fetch_related_prefixes,
    )

    # Both questions first, with nothing locked: they can take half a minute.
    prefix = str(tracked.prefix)
    overview = await fetch_prefix_overview(prefix, max_age=MAX_ANSWER_AGE_SECONDS)
    related = await fetch_related_prefixes(prefix, max_age=MAX_ANSWER_AGE_SECONDS)

    # Then the row as it is now. Another check, or a person who allows an
    # origin or stops tracking, comes before this one or after it.
    row = await db.scalar(
        select(BGPTrackedPrefix)
        .where(BGPTrackedPrefix.id == tracked.id)
        .with_for_update(key_share=True)
        .execution_options(populate_existing=True)
    )
    if row is None:
        return None
    tracked = row

    allowed = expected_origin_set(tracked)
    opened = 0
    observed_origins: list[int] = []
    # The kinds whose open detections the answers may close.
    answered: set[str] = set()

    # ── exact-prefix hijack ───────────────────────────────────────────
    if overview.get("available"):
        answered.add(KIND_PREFIX_HIJACK)
        # An answer for the wider prefix around ours means that nobody
        # announces ours, so its origins are no hijack (#7019).
        exact = [] if overview.get("is_less_specific") else overview.get("asns") or []
        for entry in exact:
            origin = entry.get("asn")
            if origin is None:
                continue
            try:
                origin_i = int(origin)
            except (TypeError, ValueError):
                continue
            observed_origins.append(origin_i)
            if origin_i in allowed:
                continue
            status = await derive_rpki_status(db, str(tracked.prefix), origin_i)
            if status == RPKI_VALID:
                continue
            _row, was_opened = await record_detection(
                db,
                tracked=tracked,
                observed_prefix=str(tracked.prefix),
                observed_origin=origin_i,
                detection_kind=KIND_PREFIX_HIJACK,
                rpki_status=status,
                now=now,
                source=source,
                detail={"holder": entry.get("holder")},
            )
            if was_opened:
                opened += 1

    # ── more-specific (sub-prefix) hijack ─────────────────────────────
    if related.get("available"):
        tracked_net = _parse_net(str(tracked.prefix))
        listed = 0
        for entry in related.get("prefixes") or []:
            rel = (entry.get("relationship") or "").lower()
            if "more specific" not in rel:
                continue
            listed += 1
            sub_prefix = entry.get("prefix")
            origin = entry.get("origin_asn")
            if not sub_prefix or origin is None:
                continue
            try:
                origin_i = int(origin)
            except (TypeError, ValueError):
                continue
            if origin_i in allowed:
                continue
            # Guard: only sub-prefixes actually inside the tracked prefix.
            sub_net = _parse_net(str(sub_prefix))
            if tracked_net is None or sub_net is None or sub_net.version != tracked_net.version:
                continue
            try:
                inside = tracked_net.supernet_of(sub_net)  # type: ignore[arg-type]
            except (TypeError, ValueError):
                inside = False
            if not inside or sub_net.prefixlen <= tracked_net.prefixlen:
                continue
            status = await derive_rpki_status(db, str(sub_prefix), origin_i)
            if status == RPKI_VALID:
                continue
            _row, was_opened = await record_detection(
                db,
                tracked=tracked,
                observed_prefix=str(sub_prefix),
                observed_origin=origin_i,
                detection_kind=KIND_MORE_SPECIFIC,
                rpki_status=status,
                now=now,
                source=source,
                detail={"relationship": entry.get("relationship")},
            )
            if was_opened:
                opened += 1

        # A list that was cut does not say what is gone.
        if listed < RELATED_PREFIXES_CAP:
            answered.add(KIND_MORE_SPECIFIC)

    resolved = await resolve_stale_detections(db, tracked, answered=answered, now=now)
    unavailable = not (overview.get("available") and related.get("available"))
    if KIND_PREFIX_HIJACK in answered:
        tracked.last_seen_origins = sorted(set(observed_origins))
    if not unavailable:
        tracked.last_checked_at = now

    return {
        "prefix": str(tracked.prefix),
        "opened": opened,
        "resolved": resolved,
        "observed_origins": sorted(set(observed_origins)),
        "unavailable": unavailable,
    }


class TrackedRefresh(NamedTuple):
    """What :func:`refresh_tracked_prefixes_for_asn` did."""

    added: int
    # False: RIPEstat did not say what the AS announces.
    announced_answered: bool


async def refresh_tracked_prefixes_for_asn(
    db: AsyncSession,
    asn: ASN,
    *,
    now: datetime,
) -> TrackedRefresh:
    """Reconcile the auto-managed tracked prefixes for one AS.

    Sources:
    * ``roa`` — every distinct prefix in the AS's ``asn_rpki_roa`` rows
      (the prefixes we've asserted authority over).
    * ``announced`` — RIPEstat ``announced-prefixes`` for the AS.

    Manual rows (``source="manual"``) are never touched here. Auto rows
    that vanish from BOTH sources are removed, unless a detection is open
    on them (#6993) or somebody allowed an origin for them (#6994).
    ``expected_origin_asn`` is (re)stamped from ``asn.number`` so a
    correction propagates.

    When the announced list does not come, that is not an empty list
    (#6994): nothing is removed and no source is re-stamped.
    """
    from app.services.bgp import fetch_announced_prefixes  # noqa: PLC0415

    # Gather source prefixes.
    roa_prefixes: set[str] = set()
    roa_rows = (
        (await db.execute(select(ASNRpkiRoa.prefix).where(ASNRpkiRoa.asn_id == asn.id)))
        .scalars()
        .all()
    )
    for p in roa_rows:
        net = _parse_net(str(p))
        if net is not None:
            roa_prefixes.add(str(net))

    announced_prefixes: set[str] = set()
    ann = await fetch_announced_prefixes(int(asn.number), max_age=MAX_ANSWER_AGE_SECONDS)
    answered = bool(ann.get("available"))
    if answered:
        for entry in ann.get("prefixes") or []:
            net = _parse_net(entry.get("prefix"))
            if net is not None:
                announced_prefixes.add(str(net))

    source_by_prefix: dict[str, str] = {}
    for p in roa_prefixes | announced_prefixes:
        in_roa = p in roa_prefixes
        in_ann = p in announced_prefixes
        source_by_prefix[p] = "both" if (in_roa and in_ann) else ("roa" if in_roa else "announced")

    # Cap to keep the per-tick call fan-out bounded.
    if len(source_by_prefix) > MAX_PREFIXES_PER_ASN:
        logger.info(
            "bgp_tracked_prefix_capped",
            asn=int(asn.number),
            total=len(source_by_prefix),
            cap=MAX_PREFIXES_PER_ASN,
        )
        source_by_prefix = dict(list(source_by_prefix.items())[:MAX_PREFIXES_PER_ASN])

    existing_rows = (
        (await db.execute(select(BGPTrackedPrefix).where(BGPTrackedPrefix.asn_id == asn.id)))
        .scalars()
        .all()
    )
    existing_by_prefix: dict[str, BGPTrackedPrefix] = {}
    for row in existing_rows:
        net = _parse_net(str(row.prefix))
        existing_by_prefix[str(net) if net else str(row.prefix)] = row

    # A prefix with an open detection stays tracked, also when a hijack has
    # displaced our own announcement and no source names it any more: only
    # an answer about that prefix ends the detection, and only tracked
    # prefixes are asked about (#6993). An older version deleted such rows,
    # so one can be missing here: it is tracked again.
    open_rows = (
        (
            await db.execute(
                select(BGPHijackDetection).where(
                    BGPHijackDetection.asn_id == asn.id,
                    BGPHijackDetection.resolved_at.is_(None),
                )
            )
        )
        .scalars()
        .all()
    )
    hijacked = {str(d.tracked_prefix) for d in open_rows}
    for prefix in hijacked - existing_by_prefix.keys():
        source_by_prefix.setdefault(prefix, "announced")

    added = 0
    for prefix, src in source_by_prefix.items():
        row = existing_by_prefix.get(prefix)
        if row is None:
            row = existing_by_prefix[prefix] = BGPTrackedPrefix(
                asn_id=asn.id,
                prefix=prefix,
                expected_origin_asn=int(asn.number),
                source=src,
                enabled=True,
            )
            db.add(row)
            added += 1
        else:
            # Re-stamp derived fields; never touch a manual row's source.
            row.expected_origin_asn = int(asn.number)
            if row.source != "manual" and answered:
                row.source = src

    # Prune auto rows that disappeared from both sources. An allowed origin
    # is a person's word about the prefix, like a row added by hand: only a
    # person takes it back.
    for prefix, row in existing_by_prefix.items():
        if row.source == "manual" or row.allowed_origins or prefix in hijacked:
            continue
        if answered and prefix not in source_by_prefix:
            await db.delete(row)

    unlinked = [d for d in open_rows if d.tracked_prefix_id is None]
    if unlinked:
        await db.flush()
        for d in unlinked:
            d.tracked_prefix_id = existing_by_prefix[str(d.tracked_prefix)].id

    return TrackedRefresh(added, answered)


__all__ = [
    "KIND_PREFIX_HIJACK",
    "KIND_MORE_SPECIFIC",
    "RPKI_INVALID",
    "RPKI_UNKNOWN",
    "RPKI_VALID",
    "DEFAULT_DELIST_WINDOW",
    "derive_rpki_status",
    "severity_for_rpki",
    "expected_origin_set",
    "record_detection",
    "open_detections",
    "resolve_stale_detections",
    "evaluate_tracked_prefix",
    "refresh_tracked_prefixes_for_asn",
]
