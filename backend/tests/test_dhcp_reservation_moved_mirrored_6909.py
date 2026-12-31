"""#6909 — a reservation with a mirrored host's own name, moved to a free
address and then deleted, gave that address the host's name, status and records
for good: no integration owns the row there, so no sync takes it away.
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
    _a_records,
    _give_zone,
    _release,
    _Rig,
    _rig,
    _row,
    _scope,
    _sync,
    _values,
)

FREE = "10.68.0.50"
OTHER = "10.68.0.51"


async def _reserve(client: AsyncClient, r: _Rig, scope_id: uuid.UUID, ip: str, host: str) -> str:
    resp = await client.post(
        f"/api/v1/dhcp/scopes/{scope_id}/statics",
        headers=r.headers,
        json={"ip_address": ip, "mac_address": "02:00:5e:00:00:0a", "hostname": host},
    )
    assert resp.status_code == 201, resp.text
    return resp.json()["id"]


async def _edit(client: AsyncClient, r: _Rig, static_id: str, **changes: object) -> None:
    resp = await client.put(
        f"/api/v1/dhcp/statics/{static_id}", headers=r.headers, json={**changes, "force": True}
    )
    assert resp.status_code == 200, resp.text


def _is_free(row: IPAddress | None) -> None:
    """No row, or one as a deleted reservation leaves any other."""
    if row is None:
        return
    assert _values(row) == ("available", "", "")
    assert row.mac_address is None and not row.custom_fields


@pytest.mark.parametrize("source_gone", [False, True], ids=["host-runs", "host-gone"])
@pytest.mark.parametrize("moves", [1, 2], ids=["moved-once", "moved-twice"])
@pytest.mark.asyncio
async def test_the_address_moved_to_is_free_again(
    client: AsyncClient, db_session: AsyncSession, moves: int, source_gone: bool
) -> None:
    r = await _rig(db_session)
    zone = await _give_zone(db_session, r)
    host = await _row(db_session, r, ADDRS[0])
    assert host is not None
    name, description = host.hostname, host.description
    assert name and description
    sid = await _reserve(client, r, await _scope(db_session, r), ADDRS[0], name)
    if source_gone:
        await _sync(db_session, r, [])

    target = FREE
    await _edit(client, r, sid, ip_address=FREE)
    if moves == 2:
        await _sync(db_session, r, [] if source_gone else ADDRS)
        target = OTHER
        await _edit(client, r, sid, ip_address=OTHER)
        _is_free(await _row(db_session, r, FREE))
    await _sync(db_session, r, [] if source_gone else ADDRS)
    moved = await _row(db_session, r, target)
    assert moved is not None
    assert (moved.status, moved.hostname, moved.description) == ("static_dhcp", name, "")
    await _release(client, r, sid)
    await _sync(db_session, r, [] if source_gone else ADDRS)

    _is_free(await _row(db_session, r, target))
    assert target not in await _a_records(db_session, zone)
    old = await _row(db_session, r, ADDRS[0])
    if source_gone:
        assert old is None
    else:
        assert old is not None
        assert _values(old) == ("docker-container", name, description)
        assert old.docker_host_id is not None


@pytest.mark.asyncio
async def test_a_rename_before_the_move_changes_nothing(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    r = await _rig(db_session)
    host = await _row(db_session, r, ADDRS[0])
    assert host is not None
    sid = await _reserve(client, r, await _scope(db_session, r), ADDRS[0], host.hostname)
    await _edit(client, r, sid, hostname="renamed")
    await _edit(client, r, sid, ip_address=FREE)
    await _release(client, r, sid)
    _is_free(await _row(db_session, r, FREE))


@pytest.mark.asyncio
async def test_a_move_onto_another_mirrored_address_gives_that_one_back(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    r = await _rig(db_session)
    first, second = [await _row(db_session, r, a) for a in ADDRS]
    assert first is not None and second is not None
    before = _values(second)
    sid = await _reserve(client, r, await _scope(db_session, r), ADDRS[0], first.hostname)
    await _edit(client, r, sid, ip_address=ADDRS[1])
    await _release(client, r, sid)
    row = await _row(db_session, r, ADDRS[1])
    assert row is not None
    assert _values(row) == before


@pytest.mark.asyncio
async def test_text_a_person_typed_after_the_takeover_moves_with_the_device(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    r = await _rig(db_session)
    host = await _row(db_session, r, ADDRS[0])
    assert host is not None
    row_id = host.id
    sid = await _reserve(client, r, await _scope(db_session, r), ADDRS[0], host.hostname)
    resp = await client.put(
        f"/api/v1/ipam/addresses/{row_id}", json={"description": "mine"}, headers=r.headers
    )
    assert resp.status_code == 200, resp.text
    await _edit(client, r, sid, ip_address=FREE)
    moved = await _row(db_session, r, FREE)
    assert moved is not None and moved.description == "mine"


@pytest.mark.asyncio
async def test_a_row_a_person_made_still_moves_with_its_device(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    r = await _rig(db_session)
    db_session.add(
        IPAddress(
            subnet_id=r.subnet_id,
            address=OTHER,
            status="allocated",
            hostname="desk",
            description="by hand",
        )
    )
    await db_session.commit()
    sid = await _reserve(client, r, await _scope(db_session, r), OTHER, "desk")
    await _edit(client, r, sid, ip_address=FREE)
    await _release(client, r, sid)
    moved = await _row(db_session, r, FREE)
    assert moved is not None
    assert _values(moved) == ("allocated", "desk", "by hand")


def test_a_mirrors_own_custom_fields_stay_behind() -> None:
    from app.services.dhcp.static_ipam import _leave_mirror_values  # noqa: PLC0415

    st = DHCPStaticAssignment(
        ipam_metadata_snapshot={
            "custom_fields": {"netbird_id": "n1", "os": "linux", "rack": "b4"},
            "tags": {"team": "a"},
        }
    )
    _leave_mirror_values(st, None)
    assert st.ipam_metadata_snapshot == {"custom_fields": {"rack": "b4"}, "tags": {"team": "a"}}
    # Without the mirror's id, ``os`` is a person's own field.
    st.ipam_metadata_snapshot = {"custom_fields": {"os": "linux"}}
    _leave_mirror_values(st, None)
    assert st.ipam_metadata_snapshot == {"custom_fields": {"os": "linux"}}


@pytest.mark.asyncio
async def test_deleting_and_restoring_the_scope_leaves_no_host_there(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    r = await _rig(db_session)
    host = await _row(db_session, r, ADDRS[0])
    assert host is not None
    name = host.hostname
    scope_id = await _scope(db_session, r)
    sid = await _reserve(client, r, scope_id, ADDRS[0], name)
    await _edit(client, r, sid, ip_address=FREE)
    resp = await client.delete(f"/api/v1/dhcp/scopes/{scope_id}", headers=r.headers)
    assert resp.status_code == 204, resp.text
    _is_free(await _row(db_session, r, FREE))
    resp = await client.post(
        f"/api/v1/admin/trash/dhcp_scope/{scope_id}/restore", headers=r.headers
    )
    assert resp.status_code == 200, resp.text
    row = await _row(db_session, r, FREE)
    assert row is not None
    assert (row.status, row.hostname, row.description) == ("static_dhcp", name, "")
    await _release(client, r, sid)
    _is_free(await _row(db_session, r, FREE))
