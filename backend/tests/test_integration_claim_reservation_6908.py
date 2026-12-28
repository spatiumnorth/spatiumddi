"""#6908 — a mirrored address that a DHCP reservation had taken over.

Releasing the reservation after the source went left the description the mirror
had written, which then read as a person's when the host came back. A
reservation made before the upgrade was never locked, and every sync rewrote its
row.
"""

from __future__ import annotations

import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dhcp import DHCPStaticAssignment
from app.models.ipam import IPAddress
from tests.test_operator_edit_lock_6870 import (
    ADDRS,
    _release,
    _reserve,
    _Rig,
    _rig,
    _row,
    _scope,
    _sync,
)


async def _mirrored(db: AsyncSession, r: _Rig) -> IPAddress:
    row = await _row(db, r, ADDRS[0])
    assert row is not None
    return row


async def _as_an_earlier_build_left_it(db: AsyncSession, r: _Rig, static_id: str) -> None:
    """No lock on the row and no takeover record on the reservation."""
    row = await _mirrored(db, r)
    row.user_modified_at = None
    static = await db.get(DHCPStaticAssignment, uuid.UUID(static_id))
    assert static is not None
    static.ipam_metadata_snapshot = None
    await db.commit()


@pytest.mark.asyncio
async def test_a_host_that_returns_after_the_release_gets_its_name_again(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    r = await _rig(db_session)
    before = await _mirrored(db_session, r)
    name, description = before.hostname, before.description
    assert name and description
    static_id = await _reserve(client, r, await _scope(db_session, r))
    await _sync(db_session, r, [])
    await _release(client, r, static_id)
    freed = await _mirrored(db_session, r)
    assert (freed.status, freed.description or "") == ("available", "")

    await _sync(db_session, r)
    row = await _mirrored(db_session, r)
    assert (row.status, row.hostname, row.description) == ("docker-container", name, description)
    assert row.user_modified_at is None


@pytest.mark.asyncio
async def test_a_description_a_person_wrote_outlives_the_release(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    r = await _rig(db_session)
    static_id = await _reserve(client, r, await _scope(db_session, r))
    await _sync(db_session, r, [])
    row = await _mirrored(db_session, r)
    resp = await client.put(
        f"/api/v1/ipam/addresses/{row.id}", json={"description": "mine"}, headers=r.headers
    )
    assert resp.status_code == 200, resp.text
    await _release(client, r, static_id)
    assert (await _mirrored(db_session, r)).description == "mine"


@pytest.mark.parametrize("synced", [True, False], ids=["rewritten", "not-yet-rewritten"])
@pytest.mark.asyncio
async def test_saving_an_earlier_builds_reservation_holds_its_row(
    client: AsyncClient, db_session: AsyncSession, synced: bool
) -> None:
    r = await _rig(db_session)
    name = (await _mirrored(db_session, r)).hostname
    static_id = await _reserve(client, r, await _scope(db_session, r))
    await _as_an_earlier_build_left_it(db_session, r, static_id)
    if synced:
        await _sync(db_session, r)
        assert (await _mirrored(db_session, r)).status == "docker-container"

    resp = await client.put(
        f"/api/v1/dhcp/statics/{static_id}", json={"description": "desk"}, headers=r.headers
    )
    assert resp.status_code == 200, resp.text
    await _sync(db_session, r)
    row = await _mirrored(db_session, r)
    assert (row.status, row.hostname) == ("static_dhcp", "printer")

    # Releasing it gives the row back to the mirror, and never as a free address.
    await _release(client, r, static_id)
    row = await _mirrored(db_session, r)
    assert row.status == ("docker-container" if synced else "allocated")
    assert row.user_modified_at is None
    await _sync(db_session, r)
    row = await _mirrored(db_session, r)
    assert (row.status, row.hostname) == ("docker-container", name)
    await _sync(db_session, r, [])
    assert await _row(db_session, r, ADDRS[0]) is None


@pytest.mark.asyncio
async def test_saving_only_a_tag_holds_an_earlier_builds_reservation(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    r = await _rig(db_session)
    static_id = await _reserve(client, r, await _scope(db_session, r))
    await _as_an_earlier_build_left_it(db_session, r, static_id)
    row = await _mirrored(db_session, r)
    static = await db_session.get(DHCPStaticAssignment, uuid.UUID(static_id))
    assert static is not None
    static.description = row.description
    await db_session.commit()

    resp = await client.put(
        f"/api/v1/ipam/addresses/{row.id}", json={"tags": {"rack": "b4"}}, headers=r.headers
    )
    assert resp.status_code == 200, resp.text
    await _sync(db_session, r)
    row = await _mirrored(db_session, r)
    assert (row.status, row.hostname) == ("static_dhcp", "printer")
