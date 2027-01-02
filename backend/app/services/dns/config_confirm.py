"""When a record op of a split-horizon group is ``applied`` (#7660).

Under views a change reaches an agent inside a config bundle, not as an op
(``agent_config.retire_queued_ops``), and the render used to mark the op
``applied`` before any agent had asked for the bundle.

Now the render leaves it ``rendered``: queued, never shipped as an op, still
counted as pending. It becomes ``applied`` when the agent's heartbeat names a
bundle it runs whose render read the op's transaction
(``agent_config._covered_by``).

``DNSServer.running_config_etag`` says which rule a server is on:

* ``None``: its agent does not say what it runs (an agent from before this,
  or no agent yet). The render marks its ops ``applied``, as it always did.
* ``""``: it reports, and runs no bundle the control plane can name.
* an etag: the bundle it runs.

A bundle the agent could not load, or a zone it held back, makes the op
``failed`` with :data:`NOT_LOADED_PREFIX` and the agent's reason, so a wait on
it ends. Such an op is ``applied`` after all once the agent runs a bundle that
carries it.
"""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any

import structlog
from sqlalchemy import Select, and_, func, not_, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dns import DNSAgentBundle, DNSRecordOp, DNSServer, DNSView, DNSZone
from app.services.agents.config_apply import FAILED_STATUSES, is_partial_apply
from app.services.dns.agent_config import RETIRE_CHUNK, _covered_by
from app.services.dns.record_ops import RENDERED_OP_STATE, mark_ops_applied
from app.services.dns.soa_timers import agent_features

logger = structlog.get_logger(__name__)

FEATURE_RUNNING_CONFIG = "running-config"

#: Starts ``last_error`` of an op that failed because the server did not load
#: the config carrying it. Only such an op is revived by a later load.
NOT_LOADED_PREFIX = "config not loaded: "

# Chunks one heartbeat confirms; the rest waits for the next one. A bulk load
# can leave hundreds of thousands of ops, and the agent is waiting.
_MAX_CHUNKS = 40


def running_config_value(features: str | None, current: str | None) -> str | None:
    """The column for a server whose agent just sent ``features``."""
    if FEATURE_RUNNING_CONFIG not in agent_features(features):
        return None
    return current or ""


def reported_running_etag(report: dict[str, Any] | None) -> str | None:
    """The running etag of a heartbeat's ``config`` block, ``None`` when the
    block does not carry one."""
    value = (report or {}).get("running_etag")
    return value[:128] if isinstance(value, str) else None


async def settle_running_config(
    db: AsyncSession, server_id: uuid.UUID, report: dict[str, Any] | None
) -> int:
    """Settle ``server_id``'s ``rendered`` ops against what its heartbeat says.

    Runs in transactions of its own, committing per chunk: it writes op rows
    only, so it cannot cross the heartbeat's op-then-server lock order.
    Returns the number of ops that changed state.
    """
    server = (
        await db.execute(
            select(
                DNSServer.running_config_etag,
                DNSServer.config_apply_error,
                DNSServer.group_id,
            ).where(DNSServer.id == server_id)
        )
    ).one_or_none()
    if server is None:
        return 0
    running, apply_error = server.running_config_etag, server.config_apply_error
    rendered = and_(DNSRecordOp.server_id == server_id, DNSRecordOp.state == RENDERED_OP_STATE)
    not_loaded = and_(
        DNSRecordOp.server_id == server_id,
        DNSRecordOp.state == "failed",
        DNSRecordOp.last_error.startswith(NOT_LOADED_PREFIX, autoescape=True),
    )
    if running is None:
        # An agent that no longer reports (rolled back to an older image) takes
        # ops that wait on it the way every older agent always has.
        return await _apply(db, select(DNSRecordOp.id).where(rendered))
    if (
        await db.execute(select(DNSRecordOp.id).where(or_(rendered, not_loaded)).limit(1))
    ).first() is None:
        return 0

    report = report or {}
    status = report.get("status")
    error = apply_error if status != "ok" else None
    changed = 0

    covered = await _bundle_covers(db, server_id, running)
    if covered is not None:
        conds = [or_(rendered, not_loaded), covered]
        held = await _held_back(db, server.group_id, report.get("unserved_zones"))
        if held is not None:
            changed += await _fail(
                db,
                select(DNSRecordOp.id).where(rendered, covered, held),
                f"the zone is held back on this server: {error or 'see the server status'}",
            )
            conds.append(not_(held))
        changed += await _apply(db, select(DNSRecordOp.id).where(*conds))

    # The bundle the agent could not load. What the running one covers was
    # applied above; the rest of what it carries did not get there.
    failed_etag = report.get("failed_etag")
    if (
        status in FAILED_STATUSES
        and not is_partial_apply(status, str(report.get("error") or ""))
        and isinstance(failed_etag, str)
        and failed_etag != running
    ):
        lost = await _bundle_covers(db, server_id, failed_etag)
        if lost is not None:
            changed += await _fail(
                db,
                select(DNSRecordOp.id).where(rendered, lost),
                f"the server rejected the config carrying this change: "
                f"{error or 'see the server status'}",
            )
    return changed


async def _held_back(db: AsyncSession, group_id: uuid.UUID | None, reported: Any) -> Any | None:
    """The ops of the zones the agent holds back, ``None`` when it holds none.

    The same name can be a zone of its own in each of several views, and the
    agent holds back one copy. That copy is the zone's pinned to that view if
    there is one, else the unpinned zone's. A view SpatiumDDI has no row for (a
    geo view, the catch-all, #530) carries every zone of the name.
    """
    copies = {
        (str(z["zone"]).rstrip(".").lower(), str(z.get("view") or ""))
        for z in (reported if isinstance(reported, list) else [])
        if isinstance(z, dict) and z.get("zone")
    }
    if not copies:
        return None
    names = {name for name, _view in copies}
    views = {
        view.id: view.name
        for view in await db.execute(
            select(DNSView.id, DNSView.name).where(DNSView.group_id == group_id)
        )
    }
    pins: dict[str, dict[str, list[uuid.UUID]]] = {name: {} for name in names}
    zone_key = func.lower(func.rtrim(DNSZone.name, "."))
    for zone in await db.execute(
        select(DNSZone.id, zone_key.label("name"), DNSZone.view_id).where(
            DNSZone.group_id == group_id, zone_key.in_(names)
        )
    ):
        pin = views.get(zone.view_id, "") if zone.view_id else ""
        pins[zone.name].setdefault(pin, []).append(zone.id)
    held: set[uuid.UUID] = set()
    for name, view in copies:
        if view and view in views.values():
            held.update(pins[name].get(view) or pins[name].get("", []))
        else:
            held.update(i for ids in pins[name].values() for i in ids)
    op_zone = func.lower(func.rtrim(DNSRecordOp.zone_name, "."))
    return or_(
        func.coalesce(DNSRecordOp.zone_id.in_(held), False),
        and_(DNSRecordOp.zone_id.is_(None), op_zone.in_(names)),
    )


async def _bundle_covers(db: AsyncSession, server_id: uuid.UUID, etag: str) -> Any | None:
    """The ops the newest stored bundle with ``etag`` carries, or ``None`` when
    no such bundle is stored. A later render with the same content covers more."""
    if not etag:
        return None
    row = (
        await db.execute(
            select(DNSAgentBundle.snapshot_at, DNSAgentBundle.visible_xacts)
            .where(DNSAgentBundle.server_id == server_id, DNSAgentBundle.etag == etag)
            .order_by(DNSAgentBundle.dirty_watermark.desc())
            .limit(1)
        )
    ).one_or_none()
    if row is None:
        return None
    return _covered_by(row.snapshot_at, row.visible_xacts)


async def _chunks(db: AsyncSession, query: Select[Any]) -> Sequence[uuid.UUID]:
    """The next chunk of ``query``'s ids, locked ascending (``row_locks``)."""
    rows = await db.execute(query.order_by(DNSRecordOp.id).limit(RETIRE_CHUNK).with_for_update())
    return list(rows.scalars().all())


async def _apply(db: AsyncSession, query: Select[Any]) -> int:
    changed = 0
    for _ in range(_MAX_CHUNKS):
        ids = await _chunks(db, query)
        if not ids:
            break
        await mark_ops_applied(db, ids, datetime.now(UTC))
        await db.commit()
        changed += len(ids)
    return changed


async def _fail(db: AsyncSession, query: Select[Any], reason: str) -> int:
    changed = 0
    for _ in range(_MAX_CHUNKS):
        ids = await _chunks(db, query)
        if not ids:
            break
        await db.execute(
            update(DNSRecordOp)
            .where(DNSRecordOp.id.in_(ids))
            .values(
                state="failed",
                attempts=func.coalesce(DNSRecordOp.attempts, 0) + 1,
                last_error=(NOT_LOADED_PREFIX + reason)[:2000],
                next_attempt_at=None,
                updated_at=datetime.now(UTC),
            )
            .execution_options(synchronize_session=False)
        )
        await db.commit()
        changed += len(ids)
    if changed:
        logger.warning("dns_record_ops_config_not_loaded", count=changed, reason=reason[:300])
    return changed
