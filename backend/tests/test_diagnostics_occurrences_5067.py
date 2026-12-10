"""Diagnostics errors keep every occurrence, bounded (#5067)."""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta

import pytest
from httpx import AsyncClient
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.auth import User
from app.models.diagnostics import InternalError, InternalErrorOccurrence
from app.services.diagnostics import capture
from app.services.diagnostics.capture import record_unhandled_exception_async


def _failure(message: str) -> RuntimeError:
    try:
        raise RuntimeError(message)
    except RuntimeError as exc:
        return exc


async def _user(db: AsyncSession, *, superadmin: bool) -> dict[str, str]:
    user = User(
        username=f"u{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.test",
        display_name="n",
        hashed_password=hash_password("x"),
        is_superadmin=superadmin,
    )
    user.groups = []
    db.add(user)
    await db.commit()
    return {"Authorization": f"Bearer {create_access_token(str(user.id))}"}


async def _capture(db: AsyncSession, exc: RuntimeError, *, request_id: str) -> None:
    await record_unhandled_exception_async(
        db,
        service="api",
        exc=exc,
        route_or_task="GET /x",
        request_id=request_id,
    )


async def _only_error(db: AsyncSession) -> InternalError:
    db.expire_all()
    return (await db.execute(select(InternalError))).scalar_one()


async def _occurrences(db: AsyncSession, error_id: uuid.UUID) -> list[InternalErrorOccurrence]:
    res = await db.execute(
        select(InternalErrorOccurrence)
        .where(InternalErrorOccurrence.error_id == error_id)
        .order_by(InternalErrorOccurrence.occurred_at)
    )
    return list(res.scalars().all())


@pytest.mark.asyncio
async def test_repeat_adds_occurrence_and_moves_only_last_seen(db_session: AsyncSession) -> None:
    exc = _failure(f"boom {uuid.uuid4()}")
    await _capture(db_session, exc, request_id="req-1")
    first = await _only_error(db_session)
    first_seen, error_id = first.timestamp, first.id
    await _capture(db_session, exc, request_id="req-2")
    row = await _only_error(db_session)
    assert row.id == error_id
    assert row.timestamp == first_seen
    assert row.last_seen_at > first_seen
    assert row.occurrence_count == 2
    occ = await _occurrences(db_session, error_id)
    assert [o.request_id for o in occ] == ["req-1", "req-2"]
    assert occ[0].route_or_task == "GET /x"
    assert occ[0].occurred_at == first_seen
    assert occ[1].occurred_at == row.last_seen_at


@pytest.mark.asyncio
async def test_history_is_capped_but_count_is_exact(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(capture, "MAX_OCCURRENCES_PER_ERROR", 3)
    exc = _failure(f"cap {uuid.uuid4()}")
    for i in range(5):
        await _capture(db_session, exc, request_id=f"req-{i}")
    row = await _only_error(db_session)
    assert row.occurrence_count == 5
    occ = await _occurrences(db_session, row.id)
    assert [o.request_id for o in occ] == ["req-2", "req-3", "req-4"]


@pytest.mark.asyncio
async def test_occurrences_route_pages_newest_first(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _user(db_session, superadmin=True)
    exc = _failure(f"page {uuid.uuid4()}")
    for i in range(3):
        await _capture(db_session, exc, request_id=f"req-{i}")
    row = await _only_error(db_session)

    r = await client.get(
        f"/api/v1/diagnostics/errors/{row.id}/occurrences?limit=2", headers=headers
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["total"] == 3
    assert [i["request_id"] for i in body["items"]] == ["req-2", "req-1"]
    r2 = await client.get(
        f"/api/v1/diagnostics/errors/{row.id}/occurrences?limit=2&offset=2", headers=headers
    )
    assert [i["request_id"] for i in r2.json()["items"]] == ["req-0"]

    detail = (await client.get(f"/api/v1/diagnostics/errors/{row.id}", headers=headers)).json()
    assert detail["first_seen_at"] == detail["timestamp"]
    listed = (await client.get("/api/v1/diagnostics/errors", headers=headers)).json()
    assert listed[0]["first_seen_at"] == listed[0]["timestamp"]
    assert listed[0]["last_seen_at"] != listed[0]["first_seen_at"]


@pytest.mark.asyncio
async def test_occurrences_route_permission_and_404(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    exc = _failure(f"perm {uuid.uuid4()}")
    await _capture(db_session, exc, request_id="r")
    row = await _only_error(db_session)
    plain = await _user(db_session, superadmin=False)
    url = f"/api/v1/diagnostics/errors/{row.id}/occurrences"
    assert (await client.get(url, headers=plain)).status_code == 403
    assert (await client.get(url)).status_code in (401, 403)
    admin = await _user(db_session, superadmin=True)
    missing = f"/api/v1/diagnostics/errors/{uuid.uuid4()}/occurrences"
    assert (await client.get(missing, headers=admin)).status_code == 404


@pytest.mark.asyncio
async def test_delete_removes_occurrences_with_the_error(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _user(db_session, superadmin=True)
    exc = _failure(f"del {uuid.uuid4()}")
    await _capture(db_session, exc, request_id="a")
    await _capture(db_session, exc, request_id="b")
    row = await _only_error(db_session)
    r = await client.delete(f"/api/v1/diagnostics/errors/{row.id}", headers=headers)
    assert r.status_code == 204
    db_session.expire_all()
    left = (
        await db_session.execute(select(func.count()).select_from(InternalErrorOccurrence))
    ).scalar_one()
    assert left == 0


@pytest.mark.asyncio
async def test_retention_sweep_drops_old_occurrences(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.tasks import prune_internal_errors as prune
    from app.tasks.prune_internal_errors import UNACKED_RETENTION_DAYS, _sweep
    from tests.conftest import _TestSessionLocal

    @asynccontextmanager
    async def _session(**_kw: object) -> AsyncIterator[AsyncSession]:
        async with _TestSessionLocal() as s:
            yield s

    monkeypatch.setattr(prune, "task_session", _session)

    exc = _failure(f"sweep {uuid.uuid4()}")
    await _capture(db_session, exc, request_id="keep")
    error_id = (await _only_error(db_session)).id
    db_session.add(
        InternalErrorOccurrence(
            error_id=error_id,
            occurred_at=datetime.now(UTC) - timedelta(days=UNACKED_RETENTION_DAYS + 1),
            request_id="old",
        )
    )
    await db_session.commit()
    await _sweep()
    db_session.expire_all()
    occ = await _occurrences(db_session, error_id)
    assert [o.request_id for o in occ] == ["keep"]


@pytest.mark.asyncio
async def test_occurrence_failure_keeps_the_count_bump(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    exc = _failure(f"safe {uuid.uuid4()}")
    await _capture(db_session, exc, request_id="req-1")

    async def _boom(*_a: object, **_k: object) -> None:
        raise RuntimeError("occurrence table sick")

    monkeypatch.setattr(capture, "_record_occurrence", _boom)
    await _capture(db_session, exc, request_id="req-2")
    row = await _only_error(db_session)
    assert row.occurrence_count == 2
    assert [o.request_id for o in await _occurrences(db_session, row.id)] == ["req-1"]
    # A brand-new fingerprint is still stored when its history insert fails.
    try:
        raise ValueError("another fingerprint")
    except ValueError as other:
        await record_unhandled_exception_async(db_session, service="api", exc=other)
    total = (await db_session.execute(select(func.count()).select_from(InternalError))).scalar_one()
    assert total == 2
