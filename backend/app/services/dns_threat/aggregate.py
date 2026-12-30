"""Roll DNS query-log lines up into per-client hourly windows (#699).

The raw ``dns_query_log_entry`` table is operator triage on a 24 h
window. This turns it into something a detection can reason about — one
summary row per client per hour — and, crucially, one that *outlives*
the raw lines. "This host has looked like an exfil tunnel every hour
for three days" has to stay answerable after the evidence rows are
pruned.

Bucketing is fixed hourly, aligned to the hour. The aggregator
recomputes the current bucket and the previous one on every run and
upserts, which makes it idempotent, self-healing against late-arriving
log lines (agents batch and can lag), and safe to run far more often
than the bucket width — the alternative, a trailing rolling window,
would produce overlapping rows that nothing could sensibly key on. Once
an hour it also looks for older hours that were not scored whole: see
``run_aggregation``.

Rows are streamed (server-side cursor, ``yield_per`` batches) ordered by
client, and for one client by name, so the scan never holds more than one
batch and one name: a busy resolver can put seven figures of lines into a
single hour, one client can have sent them all, and this runs on the
worker alongside everything else.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import structlog
from sqlalchemy import delete, func, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dns_threat import DNSClientWindow
from app.models.logs import DNSQueryLogEntry
from app.services.dns_threat.beaconing import BeaconScan
from app.services.dns_threat.dga import DGACrop, score_crop
from app.services.dns_threat.scoring import (
    DEFAULT_BENIGN_PARENTS,
    FeatureScan,
    score_tunneling,
)

logger = structlog.get_logger(__name__)

# Windows outlive the raw log lines (24 h) by a wide margin — the whole
# point is retaining the summary after the evidence is gone — but not
# forever; this is behavioural metadata about clients.
WINDOW_RETENTION_DAYS = 30

# Scored windows below this are kept but are noise for every consumer;
# the Threat tab and the alert matcher both filter above it. Kept low so
# "nothing is scoring at all" stays distinguishable from "the feature
# isn't running".
INTERESTING_SCORE = 20.0

# The score at which a finding is worth waking someone for. Distinct
# from INTERESTING_SCORE on purpose — "worth a look on a dashboard" and
# "page me at 03:00" are different bars — but defined HERE, next to it,
# so the two are visibly a pair rather than drifting apart in separate
# modules. The alert rule imports this; a per-rule threshold_percent
# still overrides it.
ALERTING_SCORE = 60.0

# Beaconing alerts higher than tunneling. Legitimate software polls on
# a timer constantly — monitoring agents, health checks, update
# checkers — and they are indistinguishable from a callback by timing
# alone, so a lower bar would page operators about their own
# infrastructure until they turned the rule off.
BEACON_ALERTING_SCORE = 85.0

# DGA alerts higher than tunneling for the same reason beaconing does,
# plus one specific to this detection: without the NXDOMAIN prior the
# issue originally specified (the query log carries no rcode — see
# ``dga.py``), the score rests on name plausibility alone. That is a
# weaker basis than tunneling's four independent signals, so the bar to
# wake someone is set correspondingly higher.
DGA_ALERTING_SCORE = 80.0

# How far back the raw query log is kept (``prune_log_entries``) unless the
# operator sets another time. ``run_aggregation`` looks for unfinished hours
# no further back, because older evidence is gone.
RAW_LOG_RETENTION_HOURS = 24

# How far back the newest scored hour may have begun for the scores to be up
# to date. The rollup comes every 15 minutes and scores the running hour and
# the one before it, so while it runs this is an hour and a quarter at most.
# The rest is room for three missed runs.
UP_TO_DATE_WITHIN = timedelta(hours=2)

# Rows fetched per round trip from the server-side cursor in
# ``aggregate_window``. They are all the rows it holds: what it keeps of a
# client does not grow with the client's queries (#6978).
STREAM_BATCH_ROWS = 2000


def floor_hour(ts: datetime) -> datetime:
    return ts.replace(minute=0, second=0, microsecond=0)


async def aggregate_window(
    db: AsyncSession,
    *,
    window_start: datetime,
    allowlist: frozenset[str] | set[str] = DEFAULT_BENIGN_PARENTS,
) -> int:
    """Compute + upsert every client's row for one hourly bucket.

    Returns the number of client rows written.
    """
    window_end = window_start + timedelta(hours=1)
    stmt = (
        select(
            DNSQueryLogEntry.client_ip,
            DNSQueryLogEntry.qname,
            DNSQueryLogEntry.qtype,
            DNSQueryLogEntry.server_id,
            # Beaconing scores off arrival times, so the rollup needs
            # ts as well as content.
            DNSQueryLogEntry.ts,
        ).where(
            DNSQueryLogEntry.ts >= window_start,
            DNSQueryLogEntry.ts < window_end,
            DNSQueryLogEntry.client_ip.is_not(None),
        )
        # One client after the other; of one client one name after the
        # other, in the order of ``scoring.name_order``; of one name the
        # queries in the order of time. The database sorts on its disk, and
        # the scans below hold no more than the name they are at.
        .order_by(
            DNSQueryLogEntry.client_ip,
            func.translate(
                func.reverse(func.rtrim(func.lower(DNSQueryLogEntry.qname), ".")), ".", "\x01"
            ).collate("C"),
            DNSQueryLogEntry.qname.endswith("."),
            DNSQueryLogEntry.ts,
        )
        # Without ``yield_per`` an ORM-column select drains the whole
        # cursor into a list (``orm/loading.py`` ``_raw_all_rows``) even
        # under ``db.stream`` — the hour's rows all sat in worker memory
        # and a busy hour OOM-killed it (#4275). ``yield_per`` implies
        # ``stream_results`` and caps the fetch at one batch.
        .execution_options(yield_per=STREAM_BATCH_ROWS)
    )

    written = 0
    current_ip: Any = None
    crop = DGACrop()
    beacon = BeaconScan()
    features = FeatureScan(allowlist=allowlist, on_parent=crop.add)

    async def _flush() -> None:
        nonlocal written, crop, beacon, features
        if current_ip is None:
            return
        feats = features.finish()
        verdict = score_tunneling(feats)
        await _upsert(
            db,
            client_ip=str(current_ip),
            window_start=window_start,
            window_end=window_end,
            feats=feats,
            score=verdict.score,
            signals=verdict.signals_json(),
            beacon=beacon.verdict(),
            dga=score_crop(crop),
        )
        written += 1
        crop = DGACrop()
        beacon = BeaconScan()
        features = FeatureScan(allowlist=allowlist, on_parent=crop.add)

    result = await db.stream(stmt)
    async for rows in result.partitions():
        for client_ip, qname, qtype, server_id, ts in rows:
            if client_ip != current_ip:
                await _flush()
                current_ip = client_ip
            features.add(qname, qtype, server_id)
            if qname:
                # Allowlisted names are deliberately INCLUDED here, unlike
                # the tunneling ratios: a beacon to a CDN-hosted callback is
                # still a beacon, and the qname in the evidence is what lets
                # an operator judge it.
                beacon.add(qname.lower(), ts)
    await _flush()

    await db.commit()
    return written


async def _upsert(
    db: AsyncSession,
    *,
    client_ip: str,
    window_start: datetime,
    window_end: datetime,
    feats: Any,
    score: float,
    signals: list[dict[str, Any]],
    beacon: Any,
    dga: Any,
) -> None:
    """Insert or refresh one client's bucket.

    Upsert rather than insert because the same bucket is recomputed on
    subsequent runs as late log lines land; the unique constraint on
    (client_ip, window_start) is what the conflict target keys on.
    """
    values = {
        "client_ip": client_ip,
        "server_count": feats.server_count,
        "window_start": window_start,
        "window_end": window_end,
        "query_count": feats.query_count,
        "distinct_qnames": feats.distinct_qnames,
        "distinct_parents": feats.distinct_parents,
        "top_parent": feats.top_parent,
        "top_parent_subdomains": feats.top_parent_subdomains,
        "max_label_length": feats.max_label_length,
        "avg_label_length": feats.avg_label_length,
        "mean_label_entropy": feats.mean_label_entropy,
        "payload_qtype_count": feats.payload_qtype_count,
        "tunnel_score": score,
        "tunnel_signals": signals,
        "beacon_score": beacon.score,
        "beacon_candidates": beacon.candidates_json(),
        "beacon_detail": beacon.detail,
        "dga_score": dga.score,
        "dga_candidates": dga.candidates_json(),
        "dga_signals": dga.signals_json(),
        "dga_detail": dga.detail,
        "allowlisted": feats.allowlisted,
    }
    stmt = pg_insert(DNSClientWindow).values(**values)
    await db.execute(
        stmt.on_conflict_do_update(
            constraint="uq_dns_client_window_ip_bucket",
            set_={k: v for k, v in values.items() if k not in ("client_ip", "window_start")},
        )
    )


async def _unfinished_hours(
    db: AsyncSession, *, oldest: datetime, before: datetime
) -> list[datetime]:
    """The hours of which the query log has more than was scored, oldest first.

    That an hour has rows does not say that it was scored whole: the rollup may
    have stopped while the hour was running, or lines of it came in later. The
    numbers say it, because ``query_count`` counts every line that was read.

    An hour with fewer lines than were counted is one the log has only a part
    of left. Its rows know more than the log does, so it is not in the list.
    """
    logged = (
        select(
            func.date_trunc("hour", DNSQueryLogEntry.ts, "UTC").label("hour"),
            func.count().label("queries"),
        )
        .where(
            DNSQueryLogEntry.ts >= oldest,
            DNSQueryLogEntry.ts < before,
            DNSQueryLogEntry.client_ip.is_not(None),
        )
        .group_by("hour")
        .subquery()
    )
    scored = (
        select(
            DNSClientWindow.window_start.label("hour"),
            func.sum(DNSClientWindow.query_count).label("queries"),
        )
        .where(DNSClientWindow.window_start >= oldest, DNSClientWindow.window_start < before)
        .group_by("hour")
        .subquery()
    )
    unfinished = (
        select(logged.c.hour)
        .outerjoin(scored, scored.c.hour == logged.c.hour)
        .where(logged.c.queries > func.coalesce(scored.c.queries, 0))
        .order_by(logged.c.hour)
    )
    return list((await db.execute(unfinished)).scalars().all())


async def run_aggregation(
    db: AsyncSession,
    *,
    now: datetime | None = None,
    allowlist: frozenset[str] | set[str] = DEFAULT_BENIGN_PARENTS,
) -> dict[str, int]:
    """Recompute the previous and the current hourly bucket, then prune.

    Two buckets rather than one because agents batch their log shipping:
    a line generated at 10:59 can arrive at 11:02, after the 10:00
    bucket was first computed. Recomputing the previous hour picks it
    up.

    As long as the running hour has no score, a run also finishes the older
    hours (#7148): those that passed while nobody scored, the one in which the
    scoring stopped, and those of which lines came in hours later (an agent
    sends what it could not deliver once it can). That is the first run of an
    hour, or every run while nobody asks anything. Counting a day of a busy
    log takes seconds, but reading one hour of it takes up to a minute, so only
    an hour with lines that were not counted is read again.

    Oldest hour first and the running hour last, each committed by itself.
    The newest hour with a score therefore says how far the scoring has come,
    and after a run that was cut short the next one looks back again.
    """
    now = now or datetime.now(UTC)
    current = floor_hour(now)
    previous = current - timedelta(hours=1)

    hours = [previous, current]
    if await newest_scored_hour(db) != current:
        oldest = current - timedelta(hours=RAW_LOG_RETENTION_HOURS - 1)
        hours = await _unfinished_hours(db, oldest=oldest, before=previous) + hours

    written: dict[datetime, int] = {}
    failure: Exception | None = None
    for hour in hours:
        try:
            written[hour] = await aggregate_window(db, window_start=hour, allowlist=allowlist)
        except Exception as exc:  # noqa: BLE001 — raised below, after the hours that can be scored
            await db.rollback()
            failure = failure or exc
            logger.warning(
                "dns_threat_bucket_failed", bucket=hour.isoformat(), error=type(exc).__name__
            )
            continue
        if hour < previous:
            logger.info(
                "dns_threat_backfilled_bucket",
                bucket=hour.isoformat(),
                clients=written[hour],
                note="the query log had more of this hour than was scored",
            )

    cutoff = now - timedelta(days=WINDOW_RETENTION_DAYS)
    pruned = await db.execute(delete(DNSClientWindow).where(DNSClientWindow.window_start < cutoff))
    await db.commit()
    if failure is not None:
        raise failure

    return {
        "windows_current": written[current],
        "windows_previous": written[previous],
        "backfilled": sum(n for hour, n in written.items() if hour < previous),
        "pruned": pruned.rowcount or 0,
    }


async def newest_scored_hour(db: AsyncSession) -> datetime | None:
    """Start of the newest hour that has a score, or None without any score.

    An hour that nobody scored has no row, so the rows of a period cannot
    show that its last hours are missing (#7104). This asks for the whole
    install and leaves no client out: a mute hides what a client did, not
    that its hour was scored.

    The start and not the end, because the running hour is scored while it
    goes on. Only what came before its start has been looked at for sure.
    """
    newest = select(DNSClientWindow.window_start).order_by(DNSClientWindow.window_start.desc())
    return (await db.execute(newest.limit(1))).scalar_one_or_none()


def is_up_to_date(scored_until: datetime | None, *, now: datetime | None = None) -> bool:
    """Whether ``newest_scored_hour`` is as new as it is while the rollup runs."""
    if scored_until is None:
        return False
    return (now or datetime.now(UTC)) - scored_until <= UP_TO_DATE_WITHIN


async def compute_threat_summary(
    db: AsyncSession, *, hours: int = 24, min_score: float = INTERESTING_SCORE
) -> dict[str, Any]:
    """Trailing-window rollup shared by the REST endpoint, the Security
    dashboard card and the Operator Copilot.

    One implementation on purpose: the threshold is expected to be
    retuned once this meets real traffic, and three copies of the query
    would leave the copilot answering against a different definition of
    "suspicious" than the UI shows.
    """
    from sqlalchemy import func, or_

    from app.models.dns_threat_mute import DNSThreatMute

    since = datetime.now(UTC) - timedelta(hours=hours)
    # Muting is a decision that a client has been reviewed and cleared,
    # so it has to clear the client everywhere an operator looks — not
    # just stop the alert. Otherwise the Security dashboard card stays
    # red and the copilot keeps reporting a host someone already
    # triaged, which is exactly what the mute UI promises it won't do.
    muted = select(DNSThreatMute.client_ip).where(
        or_(
            DNSThreatMute.muted_until.is_(None),
            DNSThreatMute.muted_until > datetime.now(UTC),
        )
    )
    totals = (
        await db.execute(
            select(
                func.count().label("windows"),
                func.count(func.distinct(DNSClientWindow.client_ip)).label("clients"),
                func.coalesce(func.max(DNSClientWindow.tunnel_score), 0.0).label("peak"),
            ).where(
                DNSClientWindow.window_start >= since,
                DNSClientWindow.client_ip.not_in(muted),
            )
        )
    ).one()
    suspicious = (
        await db.execute(
            select(func.count(func.distinct(DNSClientWindow.client_ip))).where(
                DNSClientWindow.window_start >= since,
                DNSClientWindow.allowlisted.is_(False),
                DNSClientWindow.tunnel_score >= min_score,
                DNSClientWindow.client_ip.not_in(muted),
            )
        )
    ).scalar_one()
    # Thresholded so a clean install never names an innocent host as
    # "worst" at 0/100.
    worst = (
        await db.execute(
            select(DNSClientWindow)
            .where(
                DNSClientWindow.window_start >= since,
                DNSClientWindow.allowlisted.is_(False),
                DNSClientWindow.tunnel_score >= min_score,
                DNSClientWindow.client_ip.not_in(muted),
            )
            .order_by(DNSClientWindow.tunnel_score.desc())
            .limit(1)
        )
    ).scalar_one_or_none()
    scored_until = await newest_scored_hour(db)
    return {
        "windows_scored": totals.windows or 0,
        "clients_seen": totals.clients or 0,
        "suspicious_clients": suspicious or 0,
        "peak_score": float(totals.peak or 0.0),
        "worst_client_ip": str(worst.client_ip) if worst else None,
        "worst_client_score": worst.tunnel_score if worst else None,
        "worst_client_parent": worst.top_parent if worst else None,
        "since": since,
        # "No data" and "no threats" must stay distinguishable on every
        # surface — an idle feature rendering as an all-clear is the
        # failure this whole feature exists to avoid.
        "has_data": (totals.windows or 0) > 0,
        # Nor may "no threats" stand for hours that nobody has scored.
        "scored_until": scored_until,
        "up_to_date": is_up_to_date(scored_until),
    }
