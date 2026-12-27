"""#6079: an address reserved in two server groups' scopes stays in IPAM, with the
remaining reservation, when the other one goes. It used to be deleted with its
DNS records (Delete Scope, an import's Overwrite) or freed (deleting the one
reservation), and IPAM handed it out again while a reservation still held it."""

from __future__ import annotations

import asyncio
import json
import os
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import delete as sa_delete
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from app.api.v1.dhcp import statics as statics_api
from app.models.audit import AuditLog
from app.models.auth import User
from app.models.dhcp import DHCPScope, DHCPStaticAssignment
from app.models.dns import DNSRecord, DNSServerGroup, DNSZone
from app.models.ipam import IPAddress, IPBlock, Subnet
from app.services.ai.operations import get_operation
from app.services.dhcp import static_ipam
from app.services.dhcp.static_ipam import (
    remove_ipam_for_gone_statics,
    sweep_orphaned_static_mirrors,
)
from app.tasks.trash_purge import _release_ipam_mirrors
from tests.test_dhcp_static_readdress_live_lease import _group, _scope, _superadmin_token

IP = "10.0.0.12"
ELSEWHERE = "10.0.0.80"
MAC_ONE = "02:15:02:01:78:01"
MAC_TWO = "02:15:02:01:78:02"
FILE_MAC = "aa:bb:cc:dd:ee:99"
CIDR = "10.0.0.0/24"


async def _setup(client: AsyncClient, db: AsyncSession) -> dict[str, Any]:
    """A subnet bound to a forward zone with a scope in two groups, both
    reserving ``IP``. Scope one's is written last, so the address carries it."""
    token = await _superadmin_token(db)
    dns_group = DNSServerGroup(name=f"dg-{uuid.uuid4().hex[:6]}")
    db.add(dns_group)
    await db.flush()
    zone = DNSZone(
        group_id=dns_group.id,
        name="za.example.",
        zone_type="primary",
        kind="forward",
        primary_ns="ns1.za.example.",
        admin_email="admin.za.example.",
    )
    db.add(zone)
    await db.flush()
    group_two, _ = await _group(db, servers=0)
    subnet, scope_two = await _scope(db, group_two)
    subnet.dns_zone_id = str(zone.id)
    subnet.dns_inherit_settings = False
    group_one, _ = await _group(db, servers=0)
    scope_one = DHCPScope(group_id=group_one.id, subnet_id=subnet.id, is_active=True)
    db.add(scope_one)
    await db.flush()
    ids: dict[str, Any] = {
        "h": {"Authorization": f"Bearer {token}"},
        "subnet": subnet.id,
        "space": subnet.space_id,
        "zone": zone.id,
        "group_one": group_one.id,
        "group_two": group_two.id,
        "one": scope_one.id,
        "two": scope_two.id,
    }
    await db.commit()
    ids["st_two"] = await _reserve(client, ids, ids["two"], MAC_TWO, "two-12")
    ids["st_one"] = await _reserve(client, ids, ids["one"], MAC_ONE, "one-12")
    row = await _row(db, ids)
    assert row is not None and row.static_assignment_id == str(ids["st_one"])
    ids["row"] = row.id
    return ids


async def _reserve(
    client: AsyncClient, ids: dict, scope_id: uuid.UUID, mac: str, host: str
) -> uuid.UUID:
    r = await client.post(
        f"/api/v1/dhcp/scopes/{scope_id}/statics",
        headers=ids["h"],
        # The second of the two is another device on a held address (#6488).
        json={"ip_address": IP, "mac_address": mac, "hostname": host, "force": True},
    )
    assert r.status_code == 201, r.text
    return uuid.UUID(r.json()["id"])


async def _row(db: AsyncSession, ids: dict, ip: str = IP) -> IPAddress | None:
    res = await db.execute(
        select(IPAddress)
        .where(IPAddress.subnet_id == ids["subnet"], IPAddress.address == ip)
        .execution_options(populate_existing=True)
    )
    return res.scalar_one_or_none()


async def _names(db: AsyncSession, ids: dict, rtype: str = "A") -> set[str]:
    res = await db.execute(
        select(DNSRecord.name)
        .where(DNSRecord.zone_id == ids["zone"], DNSRecord.record_type == rtype)
        .execution_options(populate_existing=True)
    )
    return set(res.scalars().all())


async def _static(db: AsyncSession, static_id: uuid.UUID) -> DHCPStaticAssignment:
    res = await db.execute(
        select(DHCPStaticAssignment)
        .where(DHCPStaticAssignment.id == static_id)
        .execution_options(include_deleted=True, populate_existing=True)
    )
    return res.scalar_one()


async def _assert_with_two(db: AsyncSession, ids: dict) -> IPAddress:
    """The address is the same row, now group two's in every respect."""
    row = await _row(db, ids)
    assert row is not None, "the address was deleted although a reservation holds it"
    assert row.id == ids["row"]
    assert (row.status, row.hostname, str(row.mac_address), row.static_assignment_id) == (
        "static_dhcp",
        "two-12",
        MAC_TWO,
        str(ids["st_two"]),
    )
    assert (await _static(db, ids["st_two"])).ip_address_id == row.id
    names = await _names(db, ids)
    assert "two-12" in names and "one-12" not in names
    return row


async def _delete_scope(client: AsyncClient, ids: dict, scope: str, **params: Any) -> None:
    r = await client.delete(f"/api/v1/dhcp/scopes/{ids[scope]}", headers=ids["h"], params=params)
    assert r.status_code == 204, r.text


async def _alias(client: AsyncClient, ids: dict) -> None:
    r = await client.post(
        f"/api/v1/ipam/addresses/{ids['row']}/aliases",
        headers=ids["h"],
        json={"name": "www", "record_type": "CNAME"},
    )
    assert r.status_code == 201, r.text


@pytest.mark.asyncio
@pytest.mark.parametrize("permanent", [False, True])
@pytest.mark.parametrize("alias", [False, True])
async def test_delete_scope_hands_the_address_over(
    client: AsyncClient, db_session: AsyncSession, permanent: bool, alias: bool
) -> None:
    ids = await _setup(client, db_session)
    if alias:
        await _alias(client, ids)

    await _delete_scope(client, ids, "one", permanent=permanent)

    await _assert_with_two(db_session, ids)
    if alias:
        assert "www" in await _names(db_session, ids, "CNAME")
    # IPAM does not hand the address to somebody else.
    r = await client.post(
        f"/api/v1/ipam/subnets/{ids['subnet']}/addresses",
        headers=ids["h"],
        json={"address": IP, "status": "allocated", "hostname": "someone-else"},
    )
    assert r.status_code == 409, r.text
    audits = await db_session.execute(
        select(AuditLog).where(
            AuditLog.resource_type == "ip_address",
            AuditLog.resource_id == str(ids["row"]),
            AuditLog.action == "update",
        )
    )
    assert any((a.new_value or {}).get("hostname") == "two-12" for a in audits.scalars())
    assert await sweep_orphaned_static_mirrors(db_session) == 0


@pytest.mark.asyncio
async def test_restore_leaves_the_address_with_the_reservation_that_holds_it(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    ids = await _setup(client, db_session)
    await _delete_scope(client, ids, "one")

    r = await client.post(f"/api/v1/admin/trash/dhcp_scope/{ids['one']}/restore", headers=ids["h"])

    assert r.status_code == 200, r.text
    assert any(IP in w and "another DHCP reservation" in w for w in r.json()["warnings"])
    await _assert_with_two(db_session, ids)
    assert (await _static(db_session, ids["st_one"])).ip_address_id is None
    # The restored one takes over again when the holder goes.
    await _delete_scope(client, ids, "two")
    row = await _row(db_session, ids)
    assert row is not None and row.id == ids["row"]
    assert (row.hostname, row.static_assignment_id) == ("one-12", str(ids["st_one"]))


@pytest.mark.asyncio
async def test_a_reservation_in_the_trash_does_not_keep_the_address(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    ids = await _setup(client, db_session)
    await _delete_scope(client, ids, "two")

    await _delete_scope(client, ids, "one")

    assert await _row(db_session, ids) is None
    assert not {"one-12", "two-12"} & await _names(db_session, ids)


@pytest.mark.asyncio
async def test_deleting_the_subnet_takes_the_address_and_restore_gives_it_back(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    ids = await _setup(client, db_session)
    row = await _row(db_session, ids)
    assert row is not None
    row.description = "kept by the operator"
    await db_session.commit()

    r = await client.delete(
        f"/api/v1/ipam/subnets/{ids['subnet']}", headers=ids["h"], params={"force": True}
    )
    assert r.status_code == 204, r.text
    assert not {"one-12", "two-12"} & await _names(db_session, ids)
    r = await client.post(f"/api/v1/admin/trash/subnet/{ids['subnet']}/restore", headers=ids["h"])
    assert r.status_code == 200, r.text

    row = await _row(db_session, ids)
    assert row is not None
    # The reservation that had it at the delete has it again, whatever order the
    # two scopes come back in, with the operator's columns.
    assert (row.hostname, row.static_assignment_id) == ("one-12", str(ids["st_one"]))
    assert row.description == "kept by the operator"
    names = await _names(db_session, ids)
    assert "one-12" in names and "two-12" not in names


@pytest.mark.asyncio
async def test_deleting_one_reservation_hands_the_address_over(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    ids = await _setup(client, db_session)
    await _alias(client, ids)
    url = f"/api/v1/dhcp/statics/{ids['st_one']}"
    r = await client.get(f"{url}/delete-preview", headers=ids["h"])
    assert r.json() == {"alias_count": 0, "aliases": []}, r.text

    r = await client.delete(url, headers=ids["h"])

    assert r.status_code == 204, r.text
    await _assert_with_two(db_session, ids)
    assert "www" in await _names(db_session, ids, "CNAME")


@pytest.mark.asyncio
async def test_moving_a_reservation_leaves_the_old_address_to_the_other(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    ids = await _setup(client, db_session)

    r = await client.put(
        f"/api/v1/dhcp/statics/{ids['st_one']}",
        headers=ids["h"],
        json={"ip_address": ELSEWHERE, "mac_address": MAC_ONE, "hostname": "one-12"},
    )

    assert r.status_code == 200, r.text
    row = await _row(db_session, ids)
    assert row is not None and row.id == ids["row"]
    assert (row.hostname, row.static_assignment_id) == ("two-12", str(ids["st_two"]))
    moved = await _row(db_session, ids, ELSEWHERE)
    assert moved is not None and moved.static_assignment_id == str(ids["st_one"])
    assert {"one-12", "two-12"} <= await _names(db_session, ids)


async def _overwrite(client: AsyncClient, ids: dict, reservations: list[dict]) -> tuple[dict, dict]:
    conf = json.dumps(
        {"Dhcp4": {"subnet4": [{"subnet": CIDR, "reservations": reservations}]}}
    ).encode()
    target = {"target_group_id": str(ids["group_one"]), "ipam_space_id": str(ids["space"])}
    r = await client.post(
        "/api/v1/dhcp/import/kea/preview",
        headers=ids["h"],
        files={"file": ("dhcp.conf", conf)},
        data=target,
    )
    assert r.status_code == 200, r.text
    preview = r.json()
    r = await client.post(
        "/api/v1/dhcp/import/kea/commit",
        headers=ids["h"],
        json={**target, "plan": preview, "conflict_actions": {CIDR: {"action": "overwrite"}}},
    )
    assert r.status_code == 200, r.text
    (scope,) = r.json()["scopes"]
    assert scope["action_taken"] == "overwrote", scope
    return preview["conflicts"][0], scope


@pytest.mark.asyncio
async def test_overwrite_keeps_the_address_another_scope_reserves(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    ids = await _setup(client, db_session)

    conflict, scope = await _overwrite(
        client, ids, [{"hw-address": FILE_MAC, "ip-address": ELSEWHERE, "hostname": "other"}]
    )

    assert conflict["overwrite_keeps"] == [IP]
    assert conflict["overwrite_removes"] == []
    assert scope["addresses_kept"] == [IP]
    await _assert_with_two(db_session, ids)


@pytest.mark.asyncio
async def test_the_files_own_reservation_still_comes_before_the_other_scopes(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    ids = await _setup(client, db_session)

    await _overwrite(client, ids, [{"hw-address": FILE_MAC, "ip-address": IP, "hostname": "new"}])

    row = await _row(db_session, ids)
    assert row is not None
    assert (row.hostname, str(row.mac_address)) == ("new", FILE_MAC)
    assert row.static_assignment_id not in (str(ids["st_one"]), str(ids["st_two"]))


@pytest.mark.asyncio
async def test_a_reservation_gone_from_a_windows_server_leaves_the_address(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    ids = await _setup(client, db_session)
    scope = await db_session.get(DHCPScope, ids["one"])
    assert scope is not None

    audits: list[AuditLog] = []
    kept, freed = await remove_ipam_for_gone_statics(
        db_session,
        scope,
        [await _static(db_session, ids["st_one"])],
        touched_subnets=set(),
        audits=audits,
    )
    db_session.add_all(audits)
    await db_session.commit()

    assert (kept, freed) == ([IP], 0)
    await _assert_with_two(db_session, ids)


@pytest.mark.asyncio
@pytest.mark.parametrize("how", ["row_gone", "trashed"])
async def test_the_orphan_sweep_hands_the_address_over(
    client: AsyncClient, db_session: AsyncSession, how: str
) -> None:
    """Also what heals an address left linked to a trashed reservation (kept for
    its alias by the release before this one)."""
    ids = await _setup(client, db_session)
    if how == "row_gone":
        await db_session.execute(
            sa_delete(DHCPStaticAssignment).where(DHCPStaticAssignment.id == ids["st_one"])
        )
    else:
        (await _static(db_session, ids["st_one"])).deleted_at = datetime.now(UTC)
    await db_session.commit()

    assert await sweep_orphaned_static_mirrors(db_session) == 0
    await db_session.commit()

    await _assert_with_two(db_session, ids)


@pytest.mark.asyncio
@pytest.mark.parametrize("container", ["block", "space"])
async def test_deleting_a_block_or_space_takes_the_shared_address(
    client: AsyncClient, db_session: AsyncSession, container: str
) -> None:
    """Both scopes go with it, so neither takes the address over from the other."""
    ids = await _setup(client, db_session)
    subnet = await db_session.get(Subnet, ids["subnet"])
    assert subnet is not None
    block = await db_session.get(IPBlock, subnet.block_id)
    assert block is not None
    url = f"/api/v1/ipam/{container}s/{block.id if container == 'block' else ids['space']}"

    r = await client.delete(url, headers=ids["h"], params={"force": True})

    assert r.status_code == 204, r.text
    assert not {"one-12", "two-12"} & await _names(db_session, ids)
    res = await db_session.execute(
        select(IPAddress.id)
        .where(IPAddress.id == ids["row"])
        .execution_options(include_deleted=True)
    )
    assert res.first() is None


@pytest.mark.asyncio
async def test_the_server_group_delete_leaves_the_handed_over_address(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    ids = await _setup(client, db_session)
    await _delete_scope(client, ids, "one")

    r = await client.delete(f"/api/v1/dhcp/server-groups/{ids['group_one']}", headers=ids["h"])

    assert r.status_code == 204, r.text
    await _assert_with_two(db_session, ids)


@pytest.mark.asyncio
@pytest.mark.parametrize("how", ["purge", "sweep"])
async def test_purging_from_the_trash_leaves_the_handed_over_address(
    client: AsyncClient, db_session: AsyncSession, how: str
) -> None:
    ids = await _setup(client, db_session)
    await _delete_scope(client, ids, "one")

    if how == "purge":
        r = await client.delete(f"/api/v1/admin/trash/dhcp_scope/{ids['one']}", headers=ids["h"])
        assert r.status_code == 204, r.text
    else:
        cutoff = datetime.now(UTC) + timedelta(days=1)
        assert await _release_ipam_mirrors(db_session, cutoff, set()) == 1
        await db_session.commit()

    await _assert_with_two(db_session, ids)


async def _side_by_side(
    monkeypatch: pytest.MonkeyPatch, step: str, first: Any, second: Any
) -> None:
    """``first`` is held before ``step`` of ``static_ipam``, once it has decided
    who takes the address over, until ``second`` is parked on one of its locks
    or has finished."""
    engine = create_async_engine(os.environ["DATABASE_URL"], poolclass=NullPool)
    reached, finished = asyncio.Event(), asyncio.Event()
    holder: list[AsyncSession] = []
    real = getattr(static_ipam, step)

    async def held(db: AsyncSession, *args: Any, **kwargs: Any) -> None:
        if holder and db is holder[0] and not reached.is_set():
            pid = (await db.execute(text("SELECT pg_backend_pid()"))).scalar_one()
            reached.set()
            for _ in range(400):
                await db.execute(text("SELECT pg_stat_clear_snapshot()"))
                blocked = await db.scalar(
                    text(
                        "SELECT count(*) FROM pg_stat_activity "
                        "WHERE :pid = ANY(pg_blocking_pids(pid))"
                    ),
                    {"pid": pid},
                )
                if blocked or finished.is_set():
                    break
                await asyncio.sleep(0.05)
        await real(db, *args, **kwargs)

    monkeypatch.setattr(static_ipam, step, held)

    async def run(write: Any, *, is_first: bool) -> None:
        async with AsyncSession(engine, expire_on_commit=False) as db:
            if is_first:
                holder.append(db)
            user = (await db.execute(select(User).limit(1))).scalar_one()
            await write(db, user)

    try:
        one = asyncio.create_task(run(first, is_first=True))
        await asyncio.wait_for(reached.wait(), timeout=30)
        two = asyncio.create_task(run(second, is_first=False))
        two.add_done_callback(lambda _task: finished.set())
        await asyncio.wait_for(asyncio.gather(one, two), timeout=60)
    finally:
        await engine.dispose()


@pytest.mark.asyncio
@pytest.mark.parametrize("what", ["reservations", "scopes", "mixed"])
@pytest.mark.parametrize("first", ["one", "two"])
async def test_deletes_of_both_side_by_side_leave_nobody_holding_it(
    client: AsyncClient,
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    what: str,
    first: str,
) -> None:
    """Each read the other's reservation as live, and the address was handed to
    one the other delete removed."""
    ids = await _setup(client, db_session)

    def reservation(key: str) -> Any:
        async def write(db: AsyncSession, user: User) -> None:
            await statics_api.delete_static(ids[f"st_{key}"], db, user)
            await db.commit()

        return write

    def scope(key: str) -> Any:
        async def write(db: AsyncSession, user: User) -> None:
            op = get_operation("delete_scope")
            assert op is not None
            await op.apply(db, user, op.args_model(scope_id=ids[key]))

        return write

    second = "two" if first == "one" else "one"
    one, two = {
        "reservations": (reservation, reservation),
        "scopes": (scope, scope),
        "mixed": (scope, reservation),
    }[what]

    # Only the reservation that holds the row hands it over.
    step = "_hand_over_row" if first == "one" else "_lock_hand_overs"

    await _side_by_side(monkeypatch, step, one(first), two(second))

    row = await _row(db_session, ids)
    assert row is None or (row.status, row.static_assignment_id) == ("available", None)
    assert not {"one-12", "two-12"} & await _names(db_session, ids)
