"""#6908 — a mirrored address that a DHCP reservation had taken over.

Releasing the reservation after the source went left the description the mirror
had written, which then read as a person's when the host came back. A
reservation made before the upgrade was never locked, and every sync rewrote its
row.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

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


async def _reserved_first(
    client: AsyncClient, db: AsyncSession, **values: object
) -> tuple[_Rig, str]:
    """An address made by hand, a reservation on it, and only then its host."""
    r = await _rig(db)
    await _sync(db, r, [])
    db.add(IPAddress(subnet_id=r.subnet_id, address=ADDRS[0], status="available", **values))
    await db.commit()
    static_id = await _reserve(client, r, await _scope(db, r))
    await _sync(db, r)
    await _sync(db, r)
    row = await _mirrored(db, r)
    assert (row.status, row.hostname) == ("static_dhcp", "printer")
    assert row.docker_host_id is not None
    return r, static_id


@pytest.mark.parametrize("edited", [False, True], ids=["made", "typed-later"])
@pytest.mark.parametrize("host_first", [True, False], ids=["host-goes-first", "released-first"])
@pytest.mark.asyncio
async def test_a_persons_text_from_before_the_host_outlives_both(
    client: AsyncClient, db_session: AsyncSession, host_first: bool, edited: bool
) -> None:
    text = "spare for the printer"
    r, static_id = await _reserved_first(client, db_session, description="" if edited else text)
    if edited:
        row_id = (await _mirrored(db_session, r)).id
        resp = await client.put(
            f"/api/v1/ipam/addresses/{row_id}", json={"description": text}, headers=r.headers
        )
        assert resp.status_code == 200, resp.text
    if host_first:
        await _sync(db_session, r, [])
        await _release(client, r, static_id)
    else:
        await _release(client, r, static_id)
        row = await _mirrored(db_session, r)
        assert (row.status, row.hostname, row.description) == ("docker-container", "", text)
        await _sync(db_session, r)
        row = await _mirrored(db_session, r)
        assert (row.status, row.description) == ("docker-container", text)
        await _sync(db_session, r, [])
    row = await _mirrored(db_session, r)
    assert (row.status, row.hostname, row.description) == ("available", "", text)
    assert row.docker_host_id is None


@pytest.mark.asyncio
async def test_a_tag_from_before_the_host_outlives_both(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    r, static_id = await _reserved_first(client, db_session, tags={"rack": "b4"})
    await _release(client, r, static_id)
    await _sync(db_session, r)
    row = await _mirrored(db_session, r)
    assert row.status == "docker-container" and row.hostname
    await _sync(db_session, r, [])
    row = await _mirrored(db_session, r)
    assert (row.status, row.hostname, row.tags) == ("available", "", {"rack": "b4"})


@pytest.mark.asyncio
async def test_a_reservation_before_its_host_leaves_an_empty_row_to_the_mirror(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    r, static_id = await _reserved_first(client, db_session)
    await _release(client, r, static_id)
    assert (await _mirrored(db_session, r)).status == "allocated"  # never offered
    await _sync(db_session, r)
    row = await _mirrored(db_session, r)
    assert row.status == "docker-container" and row.hostname and row.user_modified_at is None
    await _sync(db_session, r, [])
    assert await _row(db_session, r, ADDRS[0]) is None


@pytest.mark.parametrize("edited", [False, True], ids=["claimed", "edited"])
@pytest.mark.asyncio
async def test_an_earlier_builds_claim_of_a_reserved_row_is_mended(
    client: AsyncClient, db_session: AsyncSession, edited: bool
) -> None:
    """That build locked the row and left no record of it. A person's own edit
    is told by its audit entry, and its lock stays."""
    r, static_id = await _reserved_first(client, db_session)
    await _as_an_earlier_build_left_it(db_session, r, static_id)
    row = await _mirrored(db_session, r)
    if edited:
        resp = await client.put(
            f"/api/v1/ipam/addresses/{row.id}", json={"hostname": "desk"}, headers=r.headers
        )
        assert resp.status_code == 200, resp.text
        static = await db_session.get(DHCPStaticAssignment, uuid.UUID(static_id))
        assert static is not None
        static.ipam_metadata_snapshot = None
    else:
        # The claim came some time after the reservation was made.
        row.user_modified_at = datetime.now(UTC) + timedelta(hours=1)
    await db_session.commit()
    locked_at = (await _mirrored(db_session, r)).user_modified_at

    await _sync(db_session, r)
    if edited:
        assert (await _mirrored(db_session, r)).user_modified_at == locked_at
        return
    await _release(client, r, static_id)
    await _sync(db_session, r)
    row = await _mirrored(db_session, r)
    assert row.status == "docker-container" and row.hostname and row.user_modified_at is None
    await _sync(db_session, r, [])
    assert await _row(db_session, r, ADDRS[0]) is None


@pytest.mark.asyncio
async def test_releasing_a_reservation_never_frees_a_discovered_address(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """The discovery sweep saw a host there; no integration owns the row."""
    r = await _rig(db_session)
    await _sync(db_session, r, [])
    db_session.add(IPAddress(subnet_id=r.subnet_id, address=ADDRS[0], status="discovered"))
    await db_session.commit()
    static_id = await _reserve(client, r, await _scope(db_session, r))
    await _release(client, r, static_id)
    assert (await _mirrored(db_session, r)).status == "discovered"
