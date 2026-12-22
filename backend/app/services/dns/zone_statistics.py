"""Per-zone query counters (#5974): the agent's report → one row per zone.

The BIND9 agent sends ``(view, zone)`` counter deltas for the zones selected
with ``DNSZone.statistics_enabled``. BIND names a zone by its view (``_default``
without views) and its name without the trailing dot; this maps that back to
the reporting server's group.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import func, or_, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dns import DNSServer, DNSView, DNSZone
from app.models.metrics import DNSMetricSample, DNSZoneMetricSample

COUNTERS = ("queries", "noerror", "nxdomain", "servfail")
# Far below Postgres' bind-parameter limit at seven columns a row.
_BATCH = 2000
# The agent reports every 60 s, stamped with the minute it reports in.
_REPORT_DUE = timedelta(seconds=90)


def _norm(name: str) -> str:
    return name.rstrip(".").lower()


async def record_zone_samples(
    db: AsyncSession, server: DNSServer, bucket_at: datetime, reported: list[dict[str, Any]]
) -> int:
    """Accumulate a report into ``(server, zone, bucket)``. Returns the rows.

    A zone the server's group does not hold (moved, deleted, in the Trash, or
    no longer selected) is dropped. The caller commits.
    """
    rows = (
        await db.execute(
            select(DNSZone.id, DNSZone.name, DNSView.name)
            .outerjoin(DNSView, DNSView.id == DNSZone.view_id)
            .where(DNSZone.group_id == server.group_id, DNSZone.statistics_enabled.is_(True))
        )
    ).all()
    pinned: dict[tuple[str, str], Any] = {}
    shared: dict[str, Any] = {}
    for zone_id, name, view in rows:
        if view is None:
            shared[_norm(name)] = zone_id
        else:
            pinned[(view, _norm(name))] = zone_id

    # A zone in no view is served in every view: its counters add up.
    totals: dict[Any, dict[str, int]] = {}
    for entry in reported:
        name = _norm(str(entry.get("zone") or ""))
        zone_id = pinned.get((str(entry.get("view") or ""), name)) or shared.get(name)
        if zone_id is None:
            continue
        total = totals.setdefault(zone_id, dict.fromkeys(COUNTERS, 0))
        for key in COUNTERS:
            total[key] += max(0, int(entry.get(key) or 0))
    if not totals:
        return 0

    values = [
        {"server_id": server.id, "zone_id": zone_id, "bucket_at": bucket_at, **total}
        for zone_id, total in totals.items()
    ]
    for start in range(0, len(values), _BATCH):
        stmt = pg_insert(DNSZoneMetricSample).values(values[start : start + _BATCH])
        await db.execute(
            stmt.on_conflict_do_update(
                constraint="pk_dns_zone_metric_sample",
                set_={k: getattr(DNSZoneMetricSample, k) + stmt.excluded[k] for k in COUNTERS},
            )
        )
    return len(values)


def _binned(column: Any, bucket_seconds: int) -> Any:
    return func.date_bin(
        timedelta(seconds=bucket_seconds), column, datetime(2000, 1, 1, tzinfo=UTC)
    ).label("bucket")


async def zone_statistics_series(
    db: AsyncSession,
    *,
    since: datetime,
    bucket_seconds: int,
    server_id: uuid.UUID | None = None,
    zone_ids: Iterable[uuid.UUID] | None = None,
    limit: int = 20,
) -> dict[str, Any]:
    """The busiest selected zones since ``since``: totals and a bucketed series.

    ``zone_total`` counts every zone with samples; ``zones`` holds the
    ``limit`` busiest, so a server with thousands selected still answers with
    a bounded body.
    """
    where = [DNSZoneMetricSample.bucket_at >= since, DNSZone.deleted_at.is_(None)]
    if server_id is not None:
        where.append(DNSZoneMetricSample.server_id == server_id)
    if zone_ids is not None:
        where.append(DNSZoneMetricSample.zone_id.in_(list(zone_ids)))
    sums = [func.sum(getattr(DNSZoneMetricSample, c)).label(c) for c in COUNTERS]
    totals = (
        select(DNSZoneMetricSample.zone_id, DNSZone.name, DNSView.name.label("view"), *sums)
        .join(DNSZone, DNSZone.id == DNSZoneMetricSample.zone_id)
        .outerjoin(DNSView, DNSView.id == DNSZone.view_id)
        .where(*where)
        .group_by(DNSZoneMetricSample.zone_id, DNSZone.name, DNSView.name)
    )
    zone_total = await db.scalar(select(func.count()).select_from(totals.subquery())) or 0
    rows = (
        await db.execute(
            totals.order_by(func.sum(DNSZoneMetricSample.queries).desc(), DNSZone.name).limit(limit)
        )
    ).all()
    points: dict[uuid.UUID, list[dict[str, Any]]] = {r.zone_id: [] for r in rows}
    if rows:
        # A zone has a row only for the minutes it was asked something, so
        # which minutes were sampled comes from the server's own samples: an
        # idle zone reads 0, not the rate of its last busy minute. A heartbeat
        # writes a minute's row (memory only, counters 0) before the counters
        # arrive, so a young row without queries is not a sampled minute yet.
        sampled_where = [
            DNSMetricSample.bucket_at >= since,
            or_(
                DNSMetricSample.queries_total > 0,
                DNSMetricSample.bucket_at < datetime.now(UTC) - _REPORT_DUE,
            ),
        ]
        if server_id is not None:
            sampled_where.append(DNSMetricSample.server_id == server_id)
        sampled = _binned(DNSMetricSample.bucket_at, bucket_seconds)
        covered: dict[datetime, int] = {
            r.bucket: int(r.samples)
            for r in await db.execute(
                select(
                    sampled, func.count(func.distinct(DNSMetricSample.bucket_at)).label("samples")
                )
                .where(*sampled_where)
                .group_by(sampled)
            )
        }
        bucket = _binned(DNSZoneMetricSample.bucket_at, bucket_seconds)
        series = await db.execute(
            select(
                DNSZoneMetricSample.zone_id,
                bucket,
                func.count(func.distinct(DNSZoneMetricSample.bucket_at)).label("samples"),
                func.sum(DNSZoneMetricSample.queries).label("queries"),
            )
            .join(DNSZone, DNSZone.id == DNSZoneMetricSample.zone_id)
            .where(*where, DNSZoneMetricSample.zone_id.in_(list(points)))
            .group_by(DNSZoneMetricSample.zone_id, bucket)
        )
        counted: dict[tuple[uuid.UUID, datetime], int] = {}
        for r in series:
            counted[(r.zone_id, r.bucket)] = int(r.queries)
            covered[r.bucket] = max(covered.get(r.bucket, 0), int(r.samples))
        for t in sorted(covered):
            for zone_id, series_points in points.items():
                series_points.append(
                    {
                        "t": t,
                        "queries": counted.get((zone_id, t), 0),
                        "covered_seconds": covered[t] * 60,
                    }
                )
    return {
        "zone_total": zone_total,
        "zones": [
            {
                "zone_id": r.zone_id,
                "name": r.name,
                "view": r.view,
                **{c: int(getattr(r, c) or 0) for c in COUNTERS},
                "points": points[r.zone_id],
            }
            for r in rows
        ],
    }
