"""DNS Zone "None" withdraws an address's aliases instead of deleting them.

#6880: they wait, as an orphan's do, and are published again when the address
gets a zone back. #6528: the address keeps no old DNS name. #6879: an extra
zone or an alias beside "None" is refused, not dropped.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncGenerator
from datetime import UTC, datetime, timedelta

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db import get_db
from app.main import app
from app.models.audit import AuditLog
from app.models.ipam import IPAddress
from app.tasks.trash_purge import _purge_dns_records
from tests._tenancy_helpers import bearer, make_user
from tests.conftest import _TestSessionLocal
from tests.test_dhcp_reservation_delete_frees_6134_6135 import (
    _delete,
    _records,
    _reserved_with_aliases,
    _row,
)
from tests.test_ipam_bulk_clear_dns_zone_2172 import _alloc, _bulk_clear, _setup, _sync_dns
from tests.test_ipam_orphan_aliases_2604 import (
    _alias_names,
    _all_alias_rows,
    _last_op,
    _live_zone,
)

_ALIASES = [{"name": "www", "record_type": "CNAME"}, {"name": "ftp", "record_type": "A"}]


async def _web(client, headers, sid, zone_id, addr: str = "10.97.5.30") -> str:
    return await _alloc(
        client, headers, sid, addr, "web", dns_zone_id=str(zone_id), aliases=_ALIASES
    )


async def _put(client, headers, ip_id: str, body: dict, expect: int = 200) -> None:
    r = await client.put(f"/api/v1/ipam/addresses/{ip_id}", headers=headers, json=body)
    assert r.status_code == expect, r.text


async def _none(client, headers, ip_id: str, how: str) -> None:
    if how == "bulk":
        await _bulk_clear(client, headers, [ip_id])
    else:
        await _put(client, headers, ip_id, {"dns_zone_id": None})


async def _zone_back(client, headers, ip_id: str, zone_id, how: str) -> None:
    if how == "bulk":
        r = await client.post(
            "/api/v1/ipam/addresses/bulk-edit",
            headers=headers,
            json={"ip_ids": [ip_id], "changes": {"dns_zone_id": str(zone_id)}},
        )
        assert r.status_code == 200, r.text
    else:
        await _put(client, headers, ip_id, {"dns_zone_id": str(zone_id)})


@pytest.mark.asyncio
@pytest.mark.parametrize("how", ["bulk", "single"])
async def test_none_withdraws_the_aliases_and_a_zone_publishes_them_again(
    client: AsyncClient, db_session: AsyncSession, how: str
) -> None:
    headers, sid, zone, _other = await _setup(client, db_session, subnet_zone=True)
    ip_id = await _web(client, headers, sid, zone.id)
    published = await _live_zone(db_session, zone.id)
    ids = {r.name: r.id for r in await _all_alias_rows(db_session, ip_id)}

    await _none(client, headers, ip_id, how)

    assert await _live_zone(db_session, zone.id) == []
    assert await _alias_names(client, headers, ip_id) == []
    assert await _last_op(db_session, zone, "www") == "delete"
    rows = await _all_alias_rows(db_session, ip_id)
    assert {r.name: r.id for r in rows} == ids
    assert all(r.deleted_at is not None for r in rows)
    for rec_id in ids.values():
        audit = await db_session.scalar(
            select(AuditLog).where(
                AuditLog.action == "soft_delete", AuditLog.resource_id == str(rec_id)
            )
        )
        assert audit is not None
    # As an orphan's: not offered in the Trash, and kept by the retention sweep.
    trash = await client.get("/api/v1/admin/trash?type=dns_record", headers=headers)
    assert trash.status_code == 200, trash.text
    assert not {str(i) for i in ids.values()} & {i["id"] for i in trash.json()["items"]}
    one = await client.post(f"/api/v1/admin/trash/dns_record/{ids['ftp']}/restore", headers=headers)
    assert one.status_code == 409, one.text
    await db_session.rollback()
    await db_session.refresh(zone)
    await _purge_dns_records(db_session, datetime.now(UTC) + timedelta(days=1), set())
    await db_session.commit()
    assert len(await _all_alias_rows(db_session, ip_id)) == 2

    await _zone_back(client, headers, ip_id, zone.id, how)

    assert await _live_zone(db_session, zone.id) == published
    assert await _alias_names(client, headers, ip_id) == ["ftp", "www"]
    assert await _last_op(db_session, zone, "www") == "create"


@pytest.mark.asyncio
async def test_sync_dns_publishes_the_waiting_aliases_with_the_host(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, sid, zone, _other = await _setup(client, db_session, subnet_zone=True)
    ip_id = await _web(client, headers, sid, zone.id)
    published = await _live_zone(db_session, zone.id)
    await _none(client, headers, ip_id, "single")

    await _sync_dns(client, headers, sid)

    assert await _live_zone(db_session, zone.id) == published


@pytest.mark.asyncio
async def test_an_alias_typed_at_none_waits(client: AsyncClient, db_session: AsyncSession) -> None:
    headers, sid, zone, _other = await _setup(client, db_session, subnet_zone=True)
    ip_id = await _alloc(client, headers, sid, "10.97.5.31", "web", dns_zone_id="")
    url = f"/api/v1/ipam/addresses/{ip_id}/aliases"
    alias = {"name": "www", "record_type": "CNAME"}

    first = await client.post(url, headers=headers, json=alias)
    assert first.status_code == 201, first.text
    assert first.json()["waiting"] is True
    again = await client.post(url, headers=headers, json=alias)
    assert again.status_code == 200, again.text
    assert again.json()["id"] == first.json()["id"]
    # A name cannot be a CNAME and an address at once, waiting or not.
    clash = await client.post(url, headers=headers, json={"name": "www", "record_type": "A"})
    assert clash.status_code == 409, clash.text
    # One added by mistake can be taken back before it was ever served.
    extra = await client.post(url, headers=headers, json={"name": "typo", "record_type": "CNAME"})
    gone = await client.delete(f"{url}/{extra.json()['id']}", headers=headers)
    assert gone.status_code == 204, gone.text
    await db_session.rollback()
    await db_session.refresh(zone)
    assert await _live_zone(db_session, zone.id) == []
    assert await _last_op(db_session, zone, "www") is None

    await _put(client, headers, ip_id, {"dns_zone_id": str(zone.id)})

    assert await _alias_names(client, headers, ip_id) == ["www"]
    target = f"web.{zone.name.rstrip('.')}."
    assert ("www", "CNAME", target) in await _live_zone(db_session, zone.id)


@pytest.mark.asyncio
async def test_orphan_back_to_allocated_with_none_leaves_them_waiting(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, sid, zone, _other = await _setup(client, db_session, subnet_zone=True)
    ip_id = await _web(client, headers, sid, zone.id)
    d = await client.delete(f"/api/v1/ipam/addresses/{ip_id}", headers=headers)
    assert d.status_code == 204, d.text

    await _put(client, headers, ip_id, {"status": "allocated", "dns_zone_id": ""})

    assert await _live_zone(db_session, zone.id) == []
    assert await _alias_names(client, headers, ip_id) == []
    await _put(client, headers, ip_id, {"dns_zone_id": str(zone.id)})
    assert await _alias_names(client, headers, ip_id) == ["ftp", "www"]


@pytest.mark.asyncio
async def test_restoring_an_orphan_that_stood_at_none_leaves_them_waiting(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, sid, zone, _other = await _setup(client, db_session, subnet_zone=True)
    ip_id = await _web(client, headers, sid, zone.id)
    await _none(client, headers, ip_id, "single")
    d = await client.delete(f"/api/v1/ipam/addresses/{ip_id}", headers=headers)
    assert d.status_code == 204, d.text

    await _put(client, headers, ip_id, {"status": "allocated"})

    assert await _live_zone(db_session, zone.id) == []
    assert await _alias_names(client, headers, ip_id) == []
    await _put(client, headers, ip_id, {"dns_zone_id": str(zone.id)})
    assert await _alias_names(client, headers, ip_id) == ["ftp", "www"]


@pytest.mark.asyncio
async def test_permanent_delete_ends_the_waiting_aliases(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, sid, zone, _other = await _setup(client, db_session, subnet_zone=True)
    ip_id = await _web(client, headers, sid, zone.id)
    await _none(client, headers, ip_id, "single")

    d = await client.delete(f"/api/v1/ipam/addresses/{ip_id}?permanent=true", headers=headers)

    assert d.status_code == 204, d.text
    assert await _all_alias_rows(db_session, ip_id) == []


@pytest.mark.asyncio
async def test_a_name_taken_meanwhile_refuses_the_zone(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, sid, zone, _other = await _setup(client, db_session, subnet_zone=True)
    zone_id = zone.id
    ip_id = await _web(client, headers, sid, zone_id)
    await _none(client, headers, ip_id, "single")
    await _alloc(client, headers, sid, "10.97.5.32", "www")

    await _put(client, headers, ip_id, {"dns_zone_id": str(zone_id)}, expect=409)
    await db_session.rollback()

    assert [r for r in await _live_zone(db_session, zone_id) if r[0] == "web"] == []
    assert await _alias_names(client, headers, ip_id) == []


@pytest.mark.asyncio
@pytest.mark.parametrize("how", ["bulk", "single"])
async def test_none_leaves_no_dns_name_on_the_address(
    client: AsyncClient, db_session: AsyncSession, how: str
) -> None:
    headers, sid, zone, _other = await _setup(client, db_session, subnet_zone=True)
    ip_id = await _web(client, headers, sid, zone.id)

    await _none(client, headers, ip_id, how)

    got = await client.get(f"/api/v1/ipam/addresses/{ip_id}", headers=headers)
    assert got.json()["fqdn"] is None
    fqdn = f"web.{zone.name.rstrip('.')}"
    export = await client.get(
        f"/api/v1/ipam/export?subnet_id={sid}&format=csv&include_addresses=true", headers=headers
    )
    assert export.status_code == 200, export.text
    assert "10.97.5.30" in export.text and fqdn not in export.text
    row = await db_session.scalar(
        select(IPAddress)
        .where(IPAddress.address == "10.97.5.30")
        .execution_options(populate_existing=True)
    )
    assert row is not None and row.reverse_zone_id is None


@pytest.mark.asyncio
@pytest.mark.parametrize("door", ["addresses", "next"])
@pytest.mark.parametrize(
    "beside", [{"extra_zone_ids": "other"}, {"aliases": [{"name": "w", "record_type": "A"}]}]
)
async def test_create_refuses_what_none_would_drop(
    client: AsyncClient, db_session: AsyncSession, door: str, beside: dict
) -> None:
    headers, sid, _zone, other = await _setup(client, db_session, subnet_zone=True)
    if "extra_zone_ids" in beside:
        beside = {"extra_zone_ids": [str(other.id)]}
    body = {"hostname": "nowhere", "dns_zone_id": "", **beside}
    if door == "addresses":
        body["address"] = "10.97.5.40"

    r = await client.post(f"/api/v1/ipam/subnets/{sid}/{door}", headers=headers, json=body)

    assert r.status_code == 422, r.text
    assert 'DNS zone "None"' in r.json()["detail"]
    assert await db_session.scalar(select(IPAddress).where(IPAddress.hostname == "nowhere")) is None


@pytest.mark.asyncio
async def test_edit_refuses_a_new_extra_zone_beside_none(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, sid, zone, other = await _setup(client, db_session, subnet_zone=True)
    zone_id, other_id = zone.id, other.id
    ip_id = await _alloc(client, headers, sid, "10.97.5.41", "h41")

    await _put(
        client,
        headers,
        ip_id,
        {"dns_zone_id": None, "extra_zone_ids": [str(other_id)]},
        expect=422,
    )
    await db_session.rollback()
    assert ("h41", "A", "10.97.5.41") in await _live_zone(db_session, zone_id)
    # Sending back the extra zones it already has, with "None", still clears.
    await _put(client, headers, ip_id, {"extra_zone_ids": [str(other_id)]})
    await _put(client, headers, ip_id, {"dns_zone_id": None, "extra_zone_ids": [str(other_id)]})
    assert await _live_zone(db_session, other_id) == []


@pytest.mark.asyncio
async def test_a_bulk_zone_pick_leaves_a_taken_name_waiting_in_the_trash(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, sid, zone, _other = await _setup(client, db_session, subnet_zone=True)
    ip_id = await _web(client, headers, sid, zone.id)
    waiting = {r.name: str(r.id) for r in await _all_alias_rows(db_session, ip_id)}
    await _none(client, headers, ip_id, "single")
    await _alloc(client, headers, sid, "10.97.5.33", "www")

    await _zone_back(client, headers, ip_id, zone.id, "bulk")

    assert await _alias_names(client, headers, ip_id) == ["ftp"]
    # With the address back in DNS, the one left over can be seen and dealt with.
    trash = await client.get("/api/v1/admin/trash?type=dns_record", headers=headers)
    assert [i["id"] for i in trash.json()["items"]] == [waiting["www"]]
    # And it does not hold up a later rename of the published address.
    await _put(client, headers, ip_id, {"hostname": "web2"})


@pytest.mark.asyncio
async def test_a_zone_the_caller_may_not_write_takes_no_alias(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, sid, zone, other = await _setup(client, db_session, subnet_zone=True)
    zone_id, other_id = zone.id, other.id
    ip_id = await _web(client, headers, sid, other_id)
    await _none(client, headers, ip_id, "single")
    user = await make_user(
        db_session,
        permissions=[
            {"action": action, "resource_type": "subnet", "resource_id": sid}
            for action in ("read", "write")
        ],
    )
    await db_session.commit()

    await _put(client, bearer(user), ip_id, {"dns_zone_id": str(zone_id)})

    assert await _live_zone(db_session, other_id) == []
    assert await _alias_names(client, headers, ip_id) == []
    await _put(client, headers, ip_id, {"dns_zone_id": str(other_id)})
    assert await _alias_names(client, headers, ip_id) == ["ftp", "www"]


@pytest.mark.asyncio
async def test_a_deleted_reservation_takes_the_waiting_aliases_to_the_trash(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, sid, zone, _, static_id = await _reserved_with_aliases(client, db_session)
    ip_id = (await _row(db_session, sid)).id
    await _put(client, headers, str(ip_id), {"dns_zone_id": None})

    await _delete(client, headers, static_id)

    trashed = await _records(db_session, zone, trashed=True)
    assert [(r.name, r.ip_address_id) for r in trashed] == [("ftp", None), ("www", None)]
    # The next host named there does not inherit them.
    await _put(
        client,
        headers,
        str(ip_id),
        {"hostname": "nas", "status": "allocated", "dns_zone_id": str(zone.id)},
    )
    assert await _alias_names(client, headers, str(ip_id)) == []


async def _own_sessions() -> AsyncGenerator[AsyncSession, None]:
    async with _TestSessionLocal() as session:
        yield session


@pytest.mark.asyncio
async def test_one_waiting_alias_added_twice_at_once_is_stored_once(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, sid, zone, _other = await _setup(client, db_session, subnet_zone=True)
    zone_id = zone.id
    ip_id = await _alloc(client, headers, sid, "10.97.5.50", "web", dns_zone_id="")
    await db_session.commit()
    app.dependency_overrides[get_db] = _own_sessions
    url = f"/api/v1/ipam/addresses/{ip_id}/aliases"
    alias = {"name": "www", "record_type": "CNAME"}

    answers = await asyncio.gather(
        *(client.post(url, headers=headers, json=alias) for _ in range(4))
    )

    assert sorted(a.status_code for a in answers) == [200, 200, 200, 201]
    assert len({a.json()["id"] for a in answers}) == 1
    await _put(client, headers, ip_id, {"dns_zone_id": str(zone_id)})
    assert await _alias_names(client, headers, ip_id) == ["www"]


@pytest.mark.asyncio
async def test_a_waiting_alias_can_be_listed_on_request(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, sid, zone, _other = await _setup(client, db_session, subnet_zone=True)
    ip_id = await _web(client, headers, sid, zone.id)
    url = f"/api/v1/ipam/addresses/{ip_id}/aliases"
    await _none(client, headers, ip_id, "single")

    listed = await client.get(f"{url}?include_waiting=true", headers=headers)

    assert listed.status_code == 200, listed.text
    assert sorted((a["name"], a["waiting"]) for a in listed.json()) == [
        ("ftp", True),
        ("www", True),
    ]
    # The plain list stays what is served.
    assert (await client.get(url, headers=headers)).json() == []
    await _put(client, headers, ip_id, {"dns_zone_id": str(zone.id)})
    listed = await client.get(f"{url}?include_waiting=true", headers=headers)
    assert [a["waiting"] for a in listed.json()] == [False, False]
