"""The stored delivery result of each forwarding target (#6036).

Every delivery path reports what happened to :func:`report`; the target row
keeps ``last_success_at``, ``last_failure_at``, ``failing_since`` and
``last_error``, which the Settings list, the API, the copilot tool and the
console notice read.

Reporting must cost a delivery nothing:

* :func:`report` only notes the outcome in memory. A writer task, run through
  ``after_commit_dispatch`` (so it outlives a Celery task's own loop), stores
  it on its own database session. Nothing it does can fail a delivery.
* One writer per target per process, at least ``MIN_WRITE_GAP_S`` apart, with
  the outcomes in between merged. A burst of events is one or two writes.
* The ``UPDATE`` itself changes the row only on a change of state, or to
  refresh a time at most once per ``REFRESH_S``. That holds across the API
  and worker processes, which report on the same targets.
* It writes no audit row (so it forwards nothing) and leaves ``modified_at``
  alone. ``modified_at`` is also the guard: an outcome of a delivery made with
  settings that have since been edited is dropped.

Times come from the database clock. The process only measures how long ago
the delivery happened, so hosts with different clocks still agree on order.
"""

from __future__ import annotations

import asyncio
import threading
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

import structlog
from sqlalchemy import ColumnElement, func, or_, text, update
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from app.db import task_connect_args
from app.models.audit_forward import AuditForwardTarget
from app.services import after_commit_dispatch, dispatch_db

logger = structlog.get_logger(__name__)

#: A success or failure time already this fresh is not rewritten.
REFRESH_S = 60
#: How long a target must have been failing, with no success since, before the
#: console notice names it. One lost delivery that another makes good within
#: this time is not announced.
NOTICE_AFTER_S = 60
#: Shortest time between two writes for one target from one process.
MIN_WRITE_GAP_S = 5.0
_WRITER_STALE_S = 30.0
ERROR_MAX = 500

# States of ``delivery_state``.
NOT_TRIED = "not_tried"
OK = "ok"
FAILING = "failing"
UNCONFIRMED = "unconfirmed"


@dataclass
class _Outcome:
    """What one process has seen for one target since its last write."""

    rev: datetime | None
    udp: bool
    succeeded: float | None = None  # ``time.monotonic()``
    failed: float | None = None
    error: str = ""


_lock = threading.Lock()
_pending: dict[str, _Outcome] = {}
_writing: dict[str, float] = {}  # target id -> the writer's last sign of life
_written: dict[str, float] = {}  # target id -> last write


def _clean(error: str) -> str:
    """``error`` as it can be stored. The text quotes what the far end sent,
    and PostgreSQL refuses a NUL in ``text``: the write would fail and the
    target would never read as failing."""
    return "".join(c if c.isprintable() else " " for c in error)[:ERROR_MAX]


def is_udp(kind: str, protocol: str | None) -> bool:
    """UDP syslog: a send that did not raise says nothing about arrival."""
    return kind == "syslog" and protocol == "udp"


def delivery_state(t: AuditForwardTarget) -> str:
    if t.failing_since is not None:
        return FAILING
    if is_udp(t.kind, t.protocol):
        return UNCONFIRMED
    return OK if t.last_success_at is not None else NOT_TRIED


def reset_row(t: AuditForwardTarget) -> None:
    """Forget the stored result: the settings it was measured with changed."""
    t.last_success_at = None
    t.last_failure_at = None
    t.failing_since = None
    t.last_error = None


def report(target: dict[str, Any], *, ok: bool, error: str = "") -> None:
    """Note one delivery outcome for ``target`` (a ``_load_targets`` dict).

    Returns at once and never raises. A dict with no ``id`` (the legacy flat
    settings, a Test probe) has no row to write to. ``error`` must already be
    free of secrets.
    """
    try:
        target_id = str(target.get("id") or "")
        if not target_id:
            return
        rev = target.get("rev")
        now = time.monotonic()
        with _lock:
            outcome = _pending.get(target_id)
            if outcome is None or outcome.rev != rev:
                udp = is_udp(str(target.get("kind") or ""), target.get("protocol"))
                outcome = _pending[target_id] = _Outcome(rev=rev, udp=udp)
            if ok:
                outcome.succeeded = now
            else:
                outcome.failed = now
                outcome.error = _clean(error)
            if now - _writing.get(target_id, float("-inf")) < _WRITER_STALE_S:
                return
            _writing[target_id] = now
        after_commit_dispatch.dispatch("forward_status", lambda: _write_loop(target_id), count=1)
    except Exception:  # noqa: BLE001 — a status note must never break a delivery
        logger.warning("forward_status_report_failed", exc_info=True)


async def _write_loop(target_id: str) -> None:
    try:
        while True:
            with _lock:
                if target_id not in _pending:
                    _writing.pop(target_id, None)
                    return
                _writing[target_id] = time.monotonic()
            wait = _written.get(target_id, float("-inf")) + MIN_WRITE_GAP_S - time.monotonic()
            if wait > 0:
                await asyncio.sleep(wait)
            with _lock:
                outcome = _pending.pop(target_id, None)
            if outcome is None:
                continue
            try:
                async with dispatch_db.session() as db:
                    await _apply(db, uuid.UUID(target_id), outcome)
                    await db.commit()
            except Exception as exc:  # noqa: BLE001
                logger.warning("forward_status_write_failed", error=type(exc).__name__)
            _written[target_id] = time.monotonic()
    except asyncio.CancelledError:
        _writing.pop(target_id, None)
        raise


async def _apply(
    db: AsyncSession, target_id: uuid.UUID, outcome: _Outcome, *, force: bool = False
) -> None:
    """Store ``outcome``, older half first. ``force`` (the Test button) skips
    the once-a-minute and ordering conditions, not the edited-since one: it
    is the newest result there is and the operator is waiting to see it."""
    now = time.monotonic()
    steps = sorted(
        (at, ok)
        for at, ok in ((outcome.succeeded, True), (outcome.failed, False))
        if at is not None
    )
    t = AuditForwardTarget
    for at, ok in steps:
        when = func.now() - timedelta(seconds=max(0.0, now - at))
        stmt = update(t).where(t.id == target_id)
        if outcome.rev is not None:
            stmt = stmt.where(t.modified_at == outcome.rev)
        values: dict[str, Any] = {"modified_at": t.modified_at}  # not an operator edit
        if ok:
            values["failing_since"] = None
            if not outcome.udp:
                values["last_success_at"] = when
            if not force:
                # A failure another process saw after this success stands.
                stmt = stmt.where(or_(t.last_failure_at.is_(None), t.last_failure_at <= when))
                changes: list[ColumnElement[bool]] = [t.failing_since.is_not(None)]
                if not outcome.udp:
                    changes += [
                        t.last_success_at.is_(None),
                        t.last_success_at < when - timedelta(seconds=REFRESH_S),
                    ]
                stmt = stmt.where(or_(*changes))
        else:
            values["failing_since"] = func.coalesce(t.failing_since, when)
            values["last_failure_at"] = when
            values["last_error"] = outcome.error
            if not force:
                stmt = stmt.where(or_(t.last_success_at.is_(None), t.last_success_at <= when))
                stmt = stmt.where(
                    or_(
                        t.failing_since.is_(None),
                        t.last_failure_at.is_(None),
                        t.last_failure_at < when - timedelta(seconds=REFRESH_S),
                    )
                )
        await db.execute(stmt.values(**values).execution_options(synchronize_session=False))


async def record_now(
    db: AsyncSession, row: AuditForwardTarget, *, ok: bool, error: str = ""
) -> None:
    """Store a Test result on the caller's session and commit it. ``row`` is
    the target as the Test read it: a result measured with settings edited
    while it ran is dropped, like any other delivery's."""
    at = time.monotonic()
    outcome = _Outcome(
        rev=row.modified_at,
        udp=is_udp(row.kind, row.protocol),
        succeeded=at if ok else None,
        failed=None if ok else at,
        error=_clean(error),
    )
    try:
        await _apply(db, row.id, outcome, force=True)
        await db.commit()
    except Exception as exc:  # noqa: BLE001 — the Test answer matters more
        await db.rollback()
        logger.warning("forward_status_write_failed", error=type(exc).__name__)


def failing_long_enough() -> Any:
    """SQL condition for the console notice (the caller also asks ``enabled``)."""
    return AuditForwardTarget.failing_since <= func.now() - timedelta(seconds=NOTICE_AFTER_S)


async def clear_all(db_url: str) -> None:
    """Forget every stored result, after a backup restore: they describe the
    moment the archive was taken, and a restored "failing" would otherwise
    stay until that target next sends."""
    engine = create_async_engine(db_url, poolclass=NullPool, connect_args=task_connect_args())
    try:
        async with engine.begin() as conn:
            await conn.execute(
                text(
                    "UPDATE audit_forward_target SET last_success_at = NULL, "
                    "last_failure_at = NULL, failing_since = NULL, last_error = NULL"
                )
            )
    finally:
        await engine.dispose()


def reset() -> None:
    """Forget the in-process state (tests)."""
    with _lock:
        _pending.clear()
        _writing.clear()
        _written.clear()
