"""#6738 — a revoked appliance at the registration and poll doors.

Both answer what the heartbeat answers (403, ``X-Spatium-Revocation:
revoked``) before anything is written. They used to write (the registration
replaced the session token) and then 500 on a response model with no
``revoked`` state. Only the holder of the row's key or token learns that the
row is revoked.
"""

from __future__ import annotations

import asyncio
import uuid
from datetime import UTC, datetime
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from httpx import AsyncClient
from sqlalchemy import delete, func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.appliance import supervisor as supervisor_mod
from app.config import settings
from app.models.appliance import Appliance, PairingClaim
from app.models.audit import AuditLog

from .conftest import _TestSessionLocal
from .test_appliance_supervisor_register import (  # noqa: F401
    _make_pairing_code,
    _no_attempt_throttle,
    _no_failure_sleep,
)
from .test_supervisor_register_key_proof import URL, _Key, _redis, _registered  # noqa: F401

_POLL = "/api/v1/appliance/supervisor/poll"
_MARKER = supervisor_mod.REVOCATION_HEADER
_SEEN = datetime(2026, 1, 1, tzinfo=UTC)


async def _set_state(db: AsyncSession, appliance_id: str, state: str) -> None:
    await db.execute(
        update(Appliance)
        .where(Appliance.id == uuid.UUID(appliance_id))
        .values(state=state, last_seen_at=_SEEN)
    )
    await db.commit()


async def _snapshot(db: AsyncSession, appliance_id: str) -> tuple[Any, ...]:
    await db.rollback()
    row = (
        await db.execute(
            select(Appliance)
            .where(Appliance.id == uuid.UUID(appliance_id))
            .execution_options(populate_existing=True)
        )
    ).scalar_one()
    return (
        row.state,
        row.session_token_hash,
        row.last_seen_at,
        row.last_seen_ip,
        row.supervisor_version,
        row.capabilities,
    )


async def _claims(db: AsyncSession) -> int:
    return int((await db.execute(select(func.count(PairingClaim.id)))).scalar_one())


@pytest.mark.asyncio
async def test_revoked_registration_is_refused_and_both_ways_back_work(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    k, aid, tok = await _registered(db_session, client, signed=True)
    await _set_state(db_session, aid, "revoked")
    await _make_pairing_code(db_session, code="33334444")
    await db_session.commit()
    before = await _snapshot(db_session, aid)

    body = k.body("33334444", supervisor_version="9.9.9", **k.proof())
    r = await client.post(URL, json=body)

    assert r.status_code == 403, r.text
    assert r.headers[_MARKER] == "revoked"
    assert await _snapshot(db_session, aid) == before
    assert await _claims(db_session) == 1  # the first registration's only
    # The token still names its row.
    hb = await client.post(
        "/api/v1/appliance/supervisor/heartbeat",
        json={"appliance_id": aid, "session_token": tok},
    )
    assert hb.headers[_MARKER] == "revoked"

    # Way back 1: re-authorized, the same key registers on the same row.
    await _set_state(db_session, aid, "approved")
    r = await client.post(URL, json=k.body("33334444", **k.proof()))
    assert r.status_code == 200, r.text
    assert (r.json()["appliance_id"], r.json()["state"]) == (aid, "approved")

    # Way back 2: deleted for good, the refused code still pairs it.
    await _set_state(db_session, aid, "revoked")
    await db_session.delete(await db_session.get(Appliance, uuid.UUID(aid)))
    await db_session.commit()
    r = await client.post(URL, json=k.body("33334444", **k.proof()))
    assert r.status_code == 200, r.text
    assert r.json()["state"] == "pending_approval"
    assert r.json()["appliance_id"] != aid


@pytest.mark.asyncio
@pytest.mark.parametrize("proof", ["unsigned", "unsigned-legacy-row", "wrong-signature"])
async def test_unproven_registration_does_not_learn_the_row_is_revoked(
    db_session: AsyncSession,
    client: AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
    proof: str,
) -> None:
    monkeypatch.setattr(settings, "appliance_unsigned_register_allowed", "legacy")
    k, aid, _ = await _registered(db_session, client, signed=proof != "unsigned-legacy-row")
    extra = k.proof(key=Ed25519PrivateKey.generate()) if proof == "wrong-signature" else {}

    approved = None
    if proof != "unsigned-legacy-row":  # an approved legacy row is let in
        approved = await client.post(URL, json=k.body("00000000", **extra))
    await _set_state(db_session, aid, "revoked")
    before = await _snapshot(db_session, aid)
    extra = k.proof(key=Ed25519PrivateKey.generate()) if proof == "wrong-signature" else {}
    r = await client.post(URL, json=k.body("00000000", **extra))

    assert r.status_code == 403, r.text
    assert _MARKER not in r.headers
    if approved is not None:
        assert r.json() == approved.json()
    else:
        assert r.json()["detail"] == supervisor_mod._UNSIGNED_REGISTER_REFUSED
    assert await _snapshot(db_session, aid) == before
    accepted = await db_session.scalar(
        select(func.count(AuditLog.id)).where(
            AuditLog.action == "appliance.supervisor_register_unsigned"
        )
    )
    assert accepted == 0


@pytest.mark.asyncio
async def test_revoked_poll_is_refused_and_writes_nothing(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    _, aid, tok = await _registered(db_session, client, signed=True)
    await _set_state(db_session, aid, "revoked")
    before = await _snapshot(db_session, aid)

    r = await client.post(_POLL, json={"appliance_id": aid, "session_token": tok})
    assert r.status_code == 403, r.text
    assert r.headers[_MARKER] == "revoked"
    assert await _snapshot(db_session, aid) == before

    wrong = await client.post(_POLL, json={"appliance_id": aid, "session_token": "nope"})
    assert wrong.status_code == 403
    assert _MARKER not in wrong.headers


@pytest.mark.asyncio
@pytest.mark.parametrize("door", ["register", "poll"])
async def test_revoke_in_flight_is_seen_before_the_write(
    db_session: AsyncSession, client: AsyncClient, door: str
) -> None:
    """The revoke holds the row, not yet committed, when the request arrives:
    the request waits for it and is refused, rather than answering from the
    state it read before the commit."""
    k, aid, tok = await _registered(db_session, client, signed=True)
    before = await _snapshot(db_session, aid)
    await db_session.commit()

    async with _TestSessionLocal() as other:
        await other.execute(
            update(Appliance).where(Appliance.id == uuid.UUID(aid)).values(state="revoked")
        )
        if door == "register":
            request = client.post(URL, json=k.body("00000000", **k.proof()))
        else:
            request = client.post(_POLL, json={"appliance_id": aid, "session_token": tok})
        task = asyncio.create_task(request)
        done, _ = await asyncio.wait({task}, timeout=1.0)
        assert not done, "the request did not wait for the revoke"
        await other.commit()
        r = await asyncio.wait_for(task, timeout=10)

    assert r.status_code == 403, r.text
    assert r.headers[_MARKER] == "revoked"
    assert (await _snapshot(db_session, aid))[1:] == before[1:]


@pytest.mark.asyncio
async def test_row_deleted_before_the_lock_registers_as_new(
    db_session: AsyncSession, client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Deleted for good between the first read and the locked one: the request
    goes on with its pairing code."""
    k, aid, _ = await _registered(db_session, client, signed=True)
    await _make_pairing_code(db_session, code="33334444")
    await db_session.commit()
    lock = supervisor_mod._lock_appliance

    async def deleted_first(db: AsyncSession, appliance_id: uuid.UUID) -> Appliance | None:
        async with _TestSessionLocal() as other:
            await other.execute(delete(Appliance).where(Appliance.id == appliance_id))
            await other.commit()
        return await lock(db, appliance_id)

    monkeypatch.setattr(supervisor_mod, "_lock_appliance", deleted_first)
    r = await client.post(URL, json=k.body("33334444", **k.proof()))

    assert r.status_code == 200, r.text
    assert r.json()["state"] == "pending_approval"
    assert r.json()["appliance_id"] != aid
    await db_session.rollback()
    ids = (await db_session.execute(select(Appliance.id))).scalars().all()
    assert [str(i) for i in ids] == [r.json()["appliance_id"]]
