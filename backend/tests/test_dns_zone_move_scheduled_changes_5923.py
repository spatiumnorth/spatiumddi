"""#5923 — moving a zone remaps each view-scoped record to the target group's
view of the same name; a pending scheduled change of such a record must carry
over instead of failing with "The record changed after this change was
scheduled"."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import hash_password
from app.models.auth import User
from app.models.dns import DNSRecord, DNSScheduledChange
from app.services.dns import scheduled_changes
from app.services.dns.scheduled_changes import record_fingerprint
from tests.test_dns_zone_group_move import (
    _commit,
    _group,
    _preview,
    _record,
    _server,
    _superadmin,
    _view,
    _zone,
)


async def _scheduled(
    db: AsyncSession, rec: DNSRecord, user: User, *, ttl: int = 600
) -> DNSScheduledChange:
    row = DNSScheduledChange(
        zone_id=rec.zone_id,
        record_id=rec.id,
        action="update",
        payload={"ttl": ttl},
        record_label=f"{rec.name} A",
        base_fingerprint=record_fingerprint(rec),
        scheduled_at=datetime.now(UTC) - timedelta(seconds=5),
        state="pending",
        created_by_user_id=user.id,
        created_by_display="t",
    )
    db.add(row)
    await db.flush()
    return row


async def _setup(db: AsyncSession, *, scoped: bool):
    user = User(
        username=f"sa{uuid.uuid4().hex[:6]}",
        email=f"{uuid.uuid4().hex[:6]}@example.com",
        display_name="sa",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    db.add(user)
    await db.flush()
    db.sync_session.expire_on_commit = False
    src = await _group(db, f"src{uuid.uuid4().hex[:5]}")
    dst = await _group(db, f"dst{uuid.uuid4().hex[:5]}")
    await _server(db, src, f"s{uuid.uuid4().hex[:5]}")
    await _server(db, dst, f"d{uuid.uuid4().hex[:5]}")
    sv = await _view(db, src, "internal")
    await _view(db, dst, "internal")
    zone = await _zone(db, src, f"z{uuid.uuid4().hex[:5]}.example.")
    rec = await _record(db, zone, "www", view=sv if scoped else None)
    change = await _scheduled(db, rec, user)
    return user, zone, dst, rec, change


@pytest.mark.asyncio
async def test_scheduled_change_survives_view_remap(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    user, zone, dst, rec, change = await _setup(db_session, scoped=True)
    token = await _superadmin(db_session, f"tok{uuid.uuid4().hex[:6]}")

    prev = (await _preview(client, token, zone, dst)).json()
    assert prev["scheduled_changes"] == 1
    assert any("scheduled record change" in w for w in prev["warnings"])

    assert (await _commit(client, token, zone, dst)).status_code == 200
    assert await scheduled_changes.run_change(db_session, change.id) == "executed"
    await db_session.refresh(rec)
    assert rec.ttl == 600


@pytest.mark.asyncio
async def test_edited_record_still_fails_after_move(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    user, zone, dst, rec, change = await _setup(db_session, scoped=True)
    token = await _superadmin(db_session, f"tok{uuid.uuid4().hex[:6]}")
    rec.value = "10.9.9.9"  # an edit after scheduling
    await db_session.flush()

    assert (await _commit(client, token, zone, dst)).status_code == 200
    assert await scheduled_changes.run_change(db_session, change.id) == "failed"


@pytest.mark.asyncio
async def test_record_without_a_view_is_unaffected(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    user, zone, dst, rec, change = await _setup(db_session, scoped=False)
    token = await _superadmin(db_session, f"tok{uuid.uuid4().hex[:6]}")
    before = change.base_fingerprint

    assert (await _commit(client, token, zone, dst)).status_code == 200
    await db_session.refresh(change)
    assert change.base_fingerprint == before
    assert await scheduled_changes.run_change(db_session, change.id) == "executed"
