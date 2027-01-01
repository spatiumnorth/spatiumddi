"""#7040: an address that the firewall leases is not free in IPAM.

The mirrors of FortiGate, PAN-OS and Meraki left every row alone that they had
not made, also one that reads ``available``, as a deleted DHCP reservation leaves
it. IPAM went on offering that address, and two machines could end with it. Such
a row is taken now, by the rules every other mirror has (#6908).
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import AsyncIterator
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import event, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.db import get_db
from app.main import app
from app.models.audit import AuditLog
from app.models.dhcp import DHCPScope
from app.models.ipam import IPAddress, IPBlock, IPSpace, Subnet
from app.models.ot import OTDevice
from app.services import firewall_mirror
from app.services.fortinet import client as fortinet
from app.services.fortinet.reconcile import reconcile_firewall
from app.services.meraki import client as meraki
from app.services.meraki.reconcile import reconcile_org
from tests import test_fortinet_reconcile, test_meraki_reconcile
from tests.conftest import _test_engine, _TestSessionLocal
from tests.firewall_mirror_helpers import VENDORS, Firewall, every_firewall, firewall
from tests.test_dhcp_static_readdress_live_lease import _group, _superadmin_token

FREE = "10.40.1.2"
MAC = "aa:bb:cc:00:00:02"
LEASE = (FREE, MAC, "laptop-2")
OTHER = ("10.40.1.3", "aa:bb:cc:00:00:03", "laptop-3")
_WAITING = text(
    "SELECT count(*) FROM pg_stat_activity"
    " WHERE datname = current_database() AND wait_event_type = 'Lock'"
)


async def _put(fw: Firewall, address: str = FREE, **values: Any) -> uuid.UUID:
    row = IPAddress(subnet_id=fw.subnet_id, address=address, **{"status": "available", **values})
    fw.db.add(row)
    await fw.db.commit()
    return row.id


async def _at(fw: Firewall, address: str = FREE) -> IPAddress | None:
    return (
        await fw.db.execute(
            select(IPAddress)
            .filter_by(address=address, subnet_id=fw.subnet_id)
            .execution_options(populate_existing=True)
        )
    ).scalar_one_or_none()


async def _in_use(fw: Firewall) -> int:
    subnet = await fw.db.get(Subnet, fw.subnet_id, populate_existing=True)
    assert subnet is not None
    return subnet.allocated_ips


def _said(warnings: list[str], address: str = FREE) -> list[str]:
    return [w for w in warnings if address in w]


async def _headers(db: AsyncSession) -> dict[str, str]:
    token = await _superadmin_token(db)
    await db.commit()
    return {"Authorization": f"Bearer {token}"}


@every_firewall
@pytest.mark.asyncio
async def test_an_empty_free_row_takes_the_lease_and_goes_with_it(
    db_session: AsyncSession, vendor: str
) -> None:
    fw = await firewall(db_session, vendor)
    row_id = await _put(fw, hostname="")

    summary = await fw.sync(leases=[LEASE, OTHER])

    row = await _at(fw)
    assert row is not None and row.id == row_id
    assert (row.status, row.hostname, str(row.mac_address)) == ("dhcp", "laptop-2", MAC)
    assert row.auto_from_lease and row.user_modified_at is None
    assert getattr(row, fw.fk) == fw.id
    assert (summary.addresses_created, summary.addresses_updated) == (1, 1)
    assert _said(summary.warnings) == []
    assert await _in_use(fw) == 2

    summary = await fw.sync(leases=[LEASE, OTHER])
    assert (summary.addresses_created, summary.addresses_updated) == (0, 0)

    # It is a lease like the others now, and goes when that ends.
    summary = await fw.sync(leases=[OTHER])
    assert (summary.addresses_deleted, await _at(fw)) == (1, None)


@every_firewall
@pytest.mark.asyncio
async def test_a_free_row_somebody_wrote_on_keeps_the_words(
    db_session: AsyncSession, vendor: str
) -> None:
    fw = await firewall(db_session, vendor)
    row_id = await _put(fw, description="spare for the printer", tags={"rack": "b4"})

    for _ in range(2):  # and again after the lease ended once
        summary = await fw.sync(leases=[LEASE])
        row = await _at(fw)
        assert row is not None and row.id == row_id
        assert (row.status, row.hostname) == ("dhcp", None)
        assert (row.description, row.tags) == ("spare for the printer", {"rack": "b4"})
        (said,) = _said(summary.warnings)
        assert "was marked available" in said and "its status is now dhcp" in said
        assert await _in_use(fw) == 1

        summary = await fw.sync(leases=[LEASE])
        assert (summary.addresses_updated, _said(summary.warnings)) == (0, [])

        await fw.sync(leases=[])
        row = await _at(fw)
        assert row is not None and row.id == row_id
        assert (row.status, getattr(row, fw.fk)) == ("available", None)
        assert (row.description, row.tags) == ("spare for the printer", {"rack": "b4"})


@pytest.mark.asyncio
async def test_what_locks_nothing_outlives_the_lease(db_session: AsyncSession) -> None:
    """Tags alone: the lease's name and MAC go on the row, and off it again."""
    fw = await firewall(db_session, "fortinet")
    row_id = await _put(fw, tags={"rack": "b4"}, custom_fields={"ticket": "OPS-1"})

    await fw.sync(leases=[LEASE])
    row = await _at(fw)
    assert row is not None and (row.status, row.hostname) == ("dhcp", "laptop-2")

    await fw.sync(leases=[])
    row = await _at(fw)
    assert row is not None and row.id == row_id
    assert (row.status, row.hostname, row.mac_address) == ("available", "", None)
    assert (row.tags, row.custom_fields) == ({"rack": "b4"}, {"ticket": "OPS-1"})
    assert (row.fortinet_firewall_id, row.auto_from_lease) == (None, False)


@pytest.mark.parametrize(
    "status", ["allocated", "reserved", "static_dhcp", "discovered", "orphan", "deprecated"]
)
@every_firewall
@pytest.mark.asyncio
async def test_a_row_that_is_not_free_is_left_alone(
    db_session: AsyncSession, vendor: str, status: str
) -> None:
    fw = await firewall(db_session, vendor)
    await _put(fw, status=status, hostname="mail")

    summary = await fw.sync(leases=[LEASE, OTHER])

    row = await _at(fw)
    assert row is not None
    assert (row.status, row.hostname, row.mac_address) == (status, "mail", None)
    assert getattr(row, fw.fk) is None and row.user_modified_at is None
    (said,) = _said(summary.warnings)
    assert "is already held by another row" in said
    assert summary.addresses_created == 1


@pytest.mark.parametrize("theirs", ["fortinet", "paloalto"])
@pytest.mark.asyncio
async def test_a_free_row_of_another_mirror_is_left_alone(
    db_session: AsyncSession, theirs: str
) -> None:
    """Another FortiGate, and another vendor's firewall. Each keeps a row freed
    that something is registered on (#6952)."""
    fw = await firewall(db_session, "fortinet")
    other = await firewall(db_session, theirs)
    await _put(fw, **{VENDORS[theirs][1]: other.id})

    summary = await fw.sync(leases=[LEASE])

    row = await _at(fw)
    assert row is not None
    assert (row.status, getattr(row, VENDORS[theirs][1])) == ("available", other.id)
    assert len(_said(summary.warnings)) == 1


@pytest.mark.asyncio
async def test_a_free_row_in_a_wider_subnet_is_not_the_lease(db_session: AsyncSession) -> None:
    """The lease belongs into the tightest subnet, where it gets its own row."""
    fw = await firewall(db_session, "fortinet")
    block = await db_session.scalar(select(IPBlock.id).filter_by(space_id=fw.space_id))
    wide = Subnet(space_id=fw.space_id, block_id=block, network="10.40.0.0/18", name="wide")
    db_session.add(wide)
    await db_session.flush()
    db_session.add(IPAddress(subnet_id=wide.id, address=FREE, status="available"))
    await db_session.commit()
    wide_id = wide.id

    await fw.sync(leases=[LEASE])

    rows = await db_session.execute(
        select(IPAddress.subnet_id, IPAddress.status).filter_by(address=FREE)
    )
    assert dict(rows.tuples().all()) == {fw.subnet_id: "dhcp", wide_id: "available"}


@pytest.mark.asyncio
async def test_a_meraki_reservation_takes_a_free_row_too(db_session: AsyncSession) -> None:
    fw = await firewall(db_session, "meraki")
    await _put(fw)
    org = await db_session.get(fw.model, fw.id)
    fake = test_meraki_reconcile._FakeClient(
        networks=[meraki._MerakiNetwork(id="N1", name="Main", product_types=["appliance"])],
        reservations={"N1": [meraki._MerakiReservation("N1", FREE, MAC, "printer")]},
    )
    with test_meraki_reconcile._patch_reconcile(fake):
        assert (await reconcile_org(db_session, org)).ok

    row = await _at(fw)
    assert row is not None
    assert (row.status, row.hostname, row.auto_from_lease) == ("reserved", "printer", False)


# ── As a person sees it ───────────────────────────────────────────────


async def _next_free(client: AsyncClient, h: dict[str, str], fw: Firewall) -> str:
    r = await client.get(f"/api/v1/ipam/subnets/{fw.subnet_id}/next-ip-preview", headers=h)
    assert r.status_code == 200, r.text
    return str(r.json()["address"])


@every_firewall
@pytest.mark.asyncio
async def test_the_address_of_a_deleted_reservation_is_not_offered_while_it_is_leased(
    client: AsyncClient, db_session: AsyncSession, vendor: str
) -> None:
    fw = await firewall(db_session, vendor)
    h = await _headers(db_session)
    group, _ = await _group(db_session)
    scope = DHCPScope(
        group_id=group.id, subnet_id=fw.subnet_id, is_active=True, address_family="ipv4"
    )
    db_session.add(scope)
    await db_session.commit()
    first = await _next_free(client, h, fw)
    r = await client.post(
        f"/api/v1/dhcp/scopes/{scope.id}/statics",
        json={"ip_address": first, "mac_address": MAC, "hostname": "old-printer"},
        headers=h,
    )
    assert r.status_code == 201, r.text
    r = await client.delete(f"/api/v1/dhcp/statics/{r.json()['id']}", headers=h)
    assert r.status_code == 204, r.text
    row = await _at(fw, first)
    assert row is not None and row.status == "available"
    assert await _next_free(client, h, fw) == first

    await fw.sync(leases=[(first, MAC, "laptop-2")])

    offered = await _next_free(client, h, fw)
    assert offered != first
    row = await _at(fw, first)
    assert row is not None and (row.status, row.hostname) == ("dhcp", "laptop-2")

    await fw.sync(leases=[])
    assert await _next_free(client, h, fw) == first


@every_firewall
@pytest.mark.asyncio
async def test_a_leased_row_renamed_while_it_was_free_follows_the_lease(
    client: AsyncClient, db_session: AsyncSession, vendor: str
) -> None:
    """The second way in. A device is on a mirrored lease, so its row is kept
    when the lease ends. Somebody renames it, and the lease comes back."""
    fw = await firewall(db_session, vendor)
    h = await _headers(db_session)
    await fw.sync(leases=[LEASE])
    row = await _at(fw)
    assert row is not None
    row_id = row.id
    db_session.add(OTDevice(ip_address_id=row_id, ot_protocol="profinet"))
    await db_session.commit()
    await fw.sync(leases=[])
    row = await _at(fw)
    assert row is not None and row.status == "available"
    r = await client.put(
        f"/api/v1/ipam/addresses/{row_id}", json={"hostname": "press-4"}, headers=h
    )
    assert r.status_code == 200, r.text

    for _ in range(2):
        await fw.sync(leases=[LEASE])
        row = await _at(fw)
        assert row is not None
        assert (row.id, row.status, row.hostname) == (row_id, "dhcp", "press-4")
        assert getattr(row, fw.fk) == fw.id

        await fw.sync(leases=[])
        row = await _at(fw)
        assert row is not None
        assert (row.id, row.status, row.hostname) == (row_id, "available", "press-4")
        assert await db_session.scalar(select(OTDevice.id).filter_by(ip_address_id=row_id))


@pytest.mark.asyncio
async def test_a_status_a_person_set_on_a_leased_row_stands(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """As for every mirror (#6908). The audit entry says that it was set while
    the firewall had the address."""
    fw = await firewall(db_session, "fortinet")
    h = await _headers(db_session)
    # A row with words on it: a pure lease's row takes no edit.
    row_id = await _put(fw, description="spare for the printer")
    await fw.sync(leases=[LEASE])
    r = await client.put(
        f"/api/v1/ipam/addresses/{row_id}", json={"status": "available"}, headers=h
    )
    assert r.status_code == 200, r.text

    summary = await fw.sync(leases=[LEASE])
    row = await _at(fw)
    assert row is not None and row.status == "available"
    assert _said(summary.warnings) == []


# ── Beside other work ─────────────────────────────────────────────────


@pytest.mark.parametrize("what", ["taken", "being taken", "deleted"])
@pytest.mark.asyncio
async def test_an_address_taken_this_moment_stays_with_who_took_it(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, what: str
) -> None:
    """Allocate IP commits between the sync's look at the row and its claim, or
    is about to, or somebody deletes the row for good. None ends the sync."""
    fw = await firewall(db_session, "fortinet")
    row_id = await _put(fw)
    look = firewall_mirror.addresses_in_space
    persons: list[asyncio.Task[None]] = []

    async def then_somebody_comes(*args: Any, **kwargs: Any) -> list[IPAddress]:
        rows = await look(*args, **kwargs)
        written = asyncio.Event()

        async def person_works() -> None:
            async with _TestSessionLocal() as person:
                row = await person.get(IPAddress, row_id)
                assert row is not None
                if what == "deleted":
                    await person.delete(row)
                else:
                    row.status, row.hostname = "allocated", "new-server"
                await person.flush()
                if what == "being taken":
                    written.set()
                    await asyncio.sleep(0.5)
                await person.commit()
                written.set()

        persons.append(asyncio.create_task(person_works()))
        await written.wait()
        return rows

    monkeypatch.setattr(firewall_mirror, "addresses_in_space", then_somebody_comes)
    summary = await fw.sync(leases=[LEASE, OTHER])
    await asyncio.gather(*persons)

    assert summary.ok and summary.addresses_created == 1
    assert "is already held by another row" in _said(summary.warnings)[0]
    row = await _at(fw)
    if what == "deleted":
        assert row is None
        monkeypatch.undo()
        await fw.sync(leases=[LEASE, OTHER])
        row = await _at(fw)
        assert row is not None and (row.status, row.hostname) == ("dhcp", "laptop-2")
    else:
        assert row is not None
        assert (row.status, row.hostname) == ("allocated", "new-server")
        assert row.fortinet_firewall_id is None


@pytest.mark.parametrize("whose", ["nobody's", "the mirror's own"])
@pytest.mark.asyncio
async def test_allocate_ip_goes_through_beside_a_sync_of_the_interfaces(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, whose: str
) -> None:
    """A sync that mirrors the interfaces holds the lock of the audit log since
    the recount of its subnets. A request has the address row by then and waits
    for that lock. A sync that waited for the row would end one of the two."""
    space = IPSpace(name=f"fw-{uuid.uuid4().hex[:8]}", description="")
    db_session.add(space)
    await db_session.flush()
    target = await test_fortinet_reconcile._make_fw(
        db_session, space, mirror_interfaces=True, mirror_dhcp_leases=True
    )
    h = await _headers(db_session)

    async def sync(*leases: tuple[str, str, str]) -> Any:
        told = test_fortinet_reconcile._FakeClient(
            interfaces=[fortinet._FortiInterface("lan", "10.40.1.0/24", "10.40.1.1", "")],
            leases=[fortinet._FortiLease(ip, mac, name, "leased") for ip, mac, name in leases],
        )
        with test_fortinet_reconcile._patch(told):
            return await reconcile_firewall(db_session, target)

    assert (await sync()).ok
    subnet_id = await db_session.scalar(select(Subnet.id).filter_by(space_id=space.id))
    owner = {} if whose == "nobody's" else {"fortinet_firewall_id": target.id}
    db_session.add(IPAddress(subnet_id=subnet_id, address=FREE, status="available", **owner))
    await db_session.commit()

    async def own_session() -> AsyncIterator[AsyncSession]:
        async with _TestSessionLocal() as session:
            yield session

    monkeypatch.setitem(app.dependency_overrides, get_db, own_session)
    look = firewall_mirror.owned_addresses_in_space
    requests: list[asyncio.Task[Any]] = []

    async def then_somebody_allocates(*args: Any, **kwargs: Any) -> list[IPAddress]:
        rows = await look(*args, **kwargs)
        path = f"/api/v1/ipam/subnets/{subnet_id}/addresses"
        body = {"address": FREE, "status": "allocated", "hostname": "new-server"}
        requests.append(asyncio.create_task(client.post(path, json=body, headers=h)))
        for _ in range(200):  # until the request waits for the sync
            await asyncio.sleep(0.02)
            async with _TestSessionLocal() as other:
                if await other.scalar(_WAITING):
                    return rows
        raise AssertionError("the request did not wait for the sync")

    monkeypatch.setattr(firewall_mirror, "owned_addresses_in_space", then_somebody_allocates)
    summary = await sync(LEASE, OTHER)
    answer = await requests[0]

    assert (answer.status_code, summary.ok) == (201, True), answer.text
    assert summary.addresses_created == 1
    row = (await db_session.execute(select(IPAddress).filter_by(address=FREE))).scalar_one()
    await db_session.refresh(row)
    assert (row.status, row.hostname) == ("allocated", "new-server")


@pytest.mark.asyncio
async def test_many_rows_are_locked_in_one_order(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Two that lock the same rows in another order each can end in a deadlock."""
    monkeypatch.setattr(firewall_mirror, "_CHUNK", 2)
    fw = await firewall(db_session, "fortinet")
    leases = [(f"10.40.1.{n}", f"aa:bb:cc:00:00:{n}", "") for n in range(10, 17)]
    ids = [await _put(fw, address) for address, _, _ in leases]
    locked: list[str] = []

    def note(_c: Any, _cur: Any, statement: str, parameters: Any, *_: Any) -> None:
        if "FROM ip_address" in statement and "FOR NO KEY UPDATE" in statement:
            locked.extend(str(value) for value in parameters)

    event.listen(_test_engine.sync_engine, "before_cursor_execute", note)
    try:
        summary = await fw.sync(leases=leases)
    finally:
        event.remove(_test_engine.sync_engine, "before_cursor_execute", note)
    assert summary.ok and summary.addresses_updated == len(leases)
    assert locked == sorted(str(i) for i in ids)


@pytest.mark.asyncio
async def test_rows_that_nothing_is_done_to_cost_no_statement(db_session: AsyncSession) -> None:
    """Fifty rows of somebody else's in the leased range are one question."""
    asked = {}
    for count in (1, 50):
        fw = await firewall(db_session, "fortinet")
        leases = [(f"10.40.1.{n}", MAC, "") for n in range(10, 10 + count)]
        for address, _, _ in leases:
            await _put(fw, address, status="allocated")
        statements: list[str] = []

        def note(_c: Any, _cur: Any, statement: str, *_: Any, seen: list[str] = statements) -> None:
            seen.append(statement)

        event.listen(_test_engine.sync_engine, "before_cursor_execute", note)
        try:
            await fw.sync(leases=leases)
        finally:
            event.remove(_test_engine.sync_engine, "before_cursor_execute", note)
        asked[count] = len(statements)
    assert asked[50] == asked[1]


@pytest.mark.asyncio
async def test_the_claim_is_on_the_record(db_session: AsyncSession) -> None:
    fw = await firewall(db_session, "fortinet")
    row_id = await _put(fw, hostname="spare")
    await fw.sync(leases=[LEASE])
    entry = await db_session.scalar(
        select(AuditLog).where(
            AuditLog.resource_type == "ip_address", AuditLog.resource_id == str(row_id)
        )
    )
    assert entry is not None
    assert entry.old_value == {"status": "available"}
    assert entry.new_value["status"] == "dhcp"
    assert entry.new_value["claimed_while_available"] == "fortinet"
