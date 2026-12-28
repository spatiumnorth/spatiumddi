"""#6934: saving a mirrored address must not delete the DHCP reservation on it.

A reservation made before the takeover locked its row (#6870) sits on a row the
integration's sync then rewrote: status and name are the source's, the
reservation is still linked. A save that changes neither the status nor the MAC
/ DUID keeps the reservation and gives the row back to it.
"""

from __future__ import annotations

import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.audit import AuditLog
from app.models.dhcp import DHCPScope, DHCPServerGroup, DHCPStaticAssignment
from app.models.dns import DNSRecord, DNSServerGroup, DNSZone
from app.models.ipam import IPAddress, Subnet
from app.services.docker.reconcile import reconcile_host
from tests.test_docker_reconcile import _engine, _make_block, _make_host, _make_space, _patch_client
from tests.test_ipam_populate_from_dns_2251 import _user
from tests.test_operator_edit_lock_6870 import ADDRS, _reserve, _row, _scope
from tests.test_operator_edit_lock_6870 import _rig as _mirror_rig

NET = [("n", "10.68.0.0/24", "10.68.0.1")]
A = "10.68.0.11"
MAC = "02:00:5e:00:00:0a"


@dataclass
class Rig:
    db: AsyncSession
    client: AsyncClient
    h: dict[str, str]
    subnet_id: uuid.UUID
    zone_id: uuid.UUID
    static_id: str
    sync: Callable[[], Awaitable[None]]

    async def row(self) -> IPAddress:
        return (
            await self.db.execute(
                select(IPAddress)
                .where(IPAddress.subnet_id == self.subnet_id, IPAddress.address == A)
                .execution_options(populate_existing=True)
            )
        ).scalar_one()

    async def statics(self) -> list[DHCPStaticAssignment]:
        res = await self.db.execute(
            select(DHCPStaticAssignment).execution_options(
                include_deleted=True, populate_existing=True
            )
        )
        return list(res.scalars().all())

    async def a_records(self) -> set[str]:
        res = await self.db.execute(
            select(DNSRecord.name).where(
                DNSRecord.zone_id == self.zone_id, DNSRecord.record_type == "A"
            )
        )
        return set(res.scalars().all())

    async def assert_reserved(self, hostname: str = "printer", mac: str = MAC) -> IPAddress:
        (st,) = await self.statics()
        row = await self.row()
        assert str(st.id) == self.static_id and st.deleted_at is None
        assert (st.hostname, str(st.mac_address)) == (hostname, mac)
        assert row.static_assignment_id == self.static_id
        assert (row.status, row.hostname, str(row.mac_address)) == ("static_dhcp", hostname, mac)
        return row

    async def release(self) -> IPAddress:
        r = await self.client.delete(f"/api/v1/dhcp/statics/{self.static_id}", headers=self.h)
        assert r.status_code == 204, r.text
        return await self.row()


async def _rig(client: AsyncClient, db: AsyncSession) -> Rig:
    """A mirrored container, a reservation on its address as a build before
    #6870 left it (no lock, no takeover record), and one sync over it."""
    h = await _user(db)
    space = await _make_space(db)
    await _make_block(db, space, "10.0.0.0/8")
    host = await _make_host(db, space, mirror_containers=True)
    await db.commit()

    async def sync() -> None:
        await db.refresh(host)
        with _patch_client(_engine(NET, [("c0", "n", A)])):
            summary = await reconcile_host(db, host)
        assert summary.ok, summary.error
        db.expire_all()

    await sync()
    subnet = (await db.execute(select(Subnet).where(Subnet.network == "10.68.0.0/24"))).scalar_one()
    dns_group = DNSServerGroup(name=f"dg-{uuid.uuid4().hex[:6]}")
    group = DHCPServerGroup(name=f"g-{uuid.uuid4().hex[:6]}")
    db.add_all([dns_group, group])
    await db.flush()
    zone = DNSZone(
        group_id=dns_group.id,
        name="m.example.",
        zone_type="primary",
        kind="forward",
        primary_ns="ns1.example.",
        admin_email="admin.example.",
    )
    db.add(zone)
    await db.flush()
    subnet.dns_inherit_settings = False
    subnet.dns_group_ids = [str(dns_group.id)]
    subnet.dns_zone_id = str(zone.id)
    scope = DHCPScope(group_id=group.id, subnet_id=subnet.id, name="sc", address_family="ipv4")
    db.add(scope)
    await db.commit()
    subnet_id, zone_id, scope_id = subnet.id, zone.id, scope.id

    r = await client.post(
        f"/api/v1/dhcp/scopes/{scope_id}/statics",
        headers=h,
        json={"ip_address": A, "mac_address": MAC, "hostname": "printer", "force": True},
    )
    assert r.status_code == 201, r.text
    rig = Rig(db, client, h, subnet_id, zone_id, r.json()["id"], sync)

    row = await rig.row()
    row.user_modified_at = None
    (st,) = await rig.statics()
    st.ipam_metadata_snapshot = None
    await db.commit()
    await sync()
    row = await rig.row()
    assert (row.status, row.hostname) == ("docker-container", "c0")
    assert row.static_assignment_id == rig.static_id
    return rig


@pytest.mark.asyncio
@pytest.mark.parametrize("how", ["tags", "description", "bulk_tags", "import", "set_static"])
async def test_save_keeps_the_reservation(
    client: AsyncClient, db_session: AsyncSession, how: str
) -> None:
    rig = await _rig(client, db_session)
    db = rig.db
    row = await rig.row()
    row_id = row.id
    mirror_description = row.description
    assert mirror_description

    if how == "bulk_tags":
        r = await client.post(
            "/api/v1/ipam/addresses/bulk-edit",
            headers=rig.h,
            json={"ip_ids": [str(row_id)], "changes": {"tags": {"a": "b"}}},
        )
        assert r.status_code == 200, r.text
        assert "was changed to match the reservation" in r.text
    elif how == "import":
        # An export of the row as the sync left it, with a tag added.
        csv = (
            "address,hostname,status,description,tags\n"
            f'{A},c0,docker-container,{mirror_description},"{{""a"": ""b""}}"\n'
        )
        r = await client.post(
            "/api/v1/ipam/import/addresses/commit",
            headers=rig.h,
            files={"file": ("a.csv", csv.encode(), "text/csv")},
            data={"subnet_id": str(rig.subnet_id), "strategy": "overwrite"},
        )
        assert r.status_code == 200, r.text
        assert r.json()["updated"] == 1, r.text
        assert "was changed to match the reservation" in r.text
    else:
        body = {
            "tags": {"tags": {"a": "b"}},
            "description": {"description": "mine"},
            "set_static": {"status": "static_dhcp"},
        }[how]
        r = await client.put(f"/api/v1/ipam/addresses/{row_id}", headers=rig.h, json=body)
        assert r.status_code == 200, r.text
        assert r.json()["status"] == "static_dhcp"

    row = await rig.assert_reserved()
    (st,) = await rig.statics()
    # The sync's description is not copied onto the reservation; a typed one is.
    assert st.description == ("mine" if how == "description" else "")
    assert row.user_modified_at is not None
    assert await rig.a_records() >= {"printer"}
    assert "c0" not in await rig.a_records()
    audits = (
        await db.execute(
            select(AuditLog.new_value).where(
                AuditLog.resource_type == "ip_address",
                AuditLog.resource_id == str(row_id),
                AuditLog.action == "update",
            )
        )
    ).scalars()
    assert any((a or {}).get("status") == "static_dhcp" for a in audits)

    await rig.sync()
    await rig.assert_reserved()

    row = await rig.release()
    assert (row.status, row.hostname) == ("docker-container", "c0")
    assert row.static_assignment_id is None
    # A value the person typed (description, status) keeps the row theirs.
    assert (row.user_modified_at is not None) == (how in ("description", "set_static"))


@pytest.mark.asyncio
async def test_a_new_name_goes_to_the_reservation(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    rig = await _rig(client, db_session)
    row_id = (await rig.row()).id
    r = await client.put(
        f"/api/v1/ipam/addresses/{row_id}", headers=rig.h, json={"hostname": "plotter"}
    )
    assert r.status_code == 200, r.text
    await rig.assert_reserved(hostname="plotter")
    assert "plotter" in await rig.a_records()
    assert "printer" not in await rig.a_records()
    await rig.sync()
    await rig.assert_reserved(hostname="plotter")


@pytest.mark.asyncio
@pytest.mark.parametrize("bulk", [False, True])
async def test_a_status_change_still_removes_it(
    client: AsyncClient, db_session: AsyncSession, bulk: bool
) -> None:
    rig = await _rig(client, db_session)
    row_id = (await rig.row()).id
    if bulk:
        r = await client.post(
            "/api/v1/ipam/addresses/bulk-edit",
            headers=rig.h,
            json={"ip_ids": [str(row_id)], "changes": {"status": "reserved"}},
        )
    else:
        r = await client.put(
            f"/api/v1/ipam/addresses/{row_id}", headers=rig.h, json={"status": "reserved"}
        )
    assert r.status_code == 200, r.text
    assert "was removed" in r.text
    assert await rig.statics() == []
    row = await rig.row()
    assert (row.status, row.static_assignment_id) == ("reserved", None)


@pytest.mark.asyncio
async def test_a_free_row_taken_back_is_counted_as_used(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    rig = await _rig(client, db_session)
    db = rig.db
    row = await rig.row()
    row_id = row.id
    # As left by someone who set it free without the right to remove reservations.
    row.status = "available"
    subnet = await db.get(Subnet, rig.subnet_id)
    assert subnet is not None
    used = subnet.allocated_ips
    subnet.allocated_ips = used - 1
    await db.commit()
    r = await client.put(
        f"/api/v1/ipam/addresses/{row_id}", headers=rig.h, json={"tags": {"a": "b"}}
    )
    assert r.status_code == 200, r.text
    await rig.assert_reserved()
    await db.refresh(subnet)
    assert subnet.allocated_ips == used


@pytest.mark.asyncio
async def test_a_reservation_in_the_trash_stays_there(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    rig = await _rig(client, db_session)
    db = rig.db
    row_id = (await rig.row()).id
    (st,) = await rig.statics()
    scope = await db.get(DHCPScope, st.scope_id)
    assert scope is not None
    st.deleted_at = scope.created_at
    await db.commit()
    r = await client.put(
        f"/api/v1/ipam/addresses/{row_id}", headers=rig.h, json={"tags": {"a": "b"}}
    )
    assert r.status_code == 200, r.text
    (st,) = await rig.statics()
    assert str(st.id) == rig.static_id and st.deleted_at is not None
    assert (await rig.row()).status == "docker-container"


_IPAM_ONLY = [{"action": "*", "resource_type": r} for r in ("subnet", "ip_address", "dns_record")]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("refused_by", "field"),
    [("permission", "hostname"), ("permission", "mac_address"), ("clash", "mac_address")],
)
async def test_a_refused_update_leaves_the_row_as_saved(
    client: AsyncClient, db_session: AsyncSession, refused_by: str, field: str
) -> None:
    rig = await _rig(client, db_session)
    db = rig.db
    row_id = (await rig.row()).id
    value = {"hostname": "plotter", "mac_address": "02:00:5e:00:00:99"}[field]
    headers = rig.h
    if refused_by == "permission":
        headers = await _user(db, _IPAM_ONLY)
    else:
        (st,) = await rig.statics()
        r = await client.post(
            f"/api/v1/dhcp/scopes/{st.scope_id}/statics",
            headers=rig.h,
            json={"ip_address": "10.68.0.50", "mac_address": value, "force": True},
        )
        assert r.status_code == 201, r.text
    r = await client.put(
        f"/api/v1/ipam/addresses/{row_id}", headers=headers, json={field: value, "force": True}
    )
    assert r.status_code == 200, r.text
    assert r.json()["dhcp_static_warning"]
    row = await rig.row()
    assert row.status == "docker-container"
    assert str(getattr(row, field)) == value
    st = next(s for s in await rig.statics() if str(s.id) == rig.static_id)
    assert (st.hostname, str(st.mac_address)) == ("printer", MAC)


@pytest.mark.asyncio
@pytest.mark.parametrize("field", ["hostname", "mac_address"])
async def test_releasing_gives_back_the_sources_values_not_the_typed_ones(
    client: AsyncClient, db_session: AsyncSession, field: str
) -> None:
    rig = await _rig(client, db_session)
    row_id = (await rig.row()).id
    value = {"hostname": "plotter", "mac_address": "02:00:5e:00:00:99"}[field]
    r = await client.put(f"/api/v1/ipam/addresses/{row_id}", headers=rig.h, json={field: value})
    assert r.status_code == 200, r.text
    row = await rig.release()
    # Docker reports no MAC: the one on the row was the reservation's.
    assert (row.status, row.hostname, row.mac_address) == ("docker-container", "c0", None)
    assert (row.fqdn or "c0").split(".")[0] == "c0"


@pytest.mark.asyncio
async def test_a_later_save_does_not_copy_the_syncs_description(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    rig = await _rig(client, db_session)
    row_id = (await rig.row()).id
    for value in ("b", "c"):
        r = await client.put(
            f"/api/v1/ipam/addresses/{row_id}", headers=rig.h, json={"tags": {"a": value}}
        )
        assert r.status_code == 200, r.text
    (st,) = await rig.statics()
    assert st.description == ""
    r = await client.put(
        f"/api/v1/ipam/addresses/{row_id}", headers=rig.h, json={"description": "mine"}
    )
    assert r.status_code == 200, r.text
    (st,) = await rig.statics()
    assert st.description == "mine"


@pytest.mark.asyncio
async def test_setting_static_dhcp_still_reaches_a_trashed_reservation(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    rig = await _rig(client, db_session)
    db = rig.db
    row_id = (await rig.row()).id
    (st,) = await rig.statics()
    scope = await db.get(DHCPScope, st.scope_id)
    assert scope is not None
    st.deleted_at = scope.created_at
    await db.commit()
    r = await client.put(
        f"/api/v1/ipam/addresses/{row_id}",
        headers=rig.h,
        json={"status": "static_dhcp", "hostname": "plotter"},
    )
    assert r.status_code == 200, r.text
    (st,) = await rig.statics()
    assert (st.hostname, st.deleted_at is not None) == ("plotter", True)


@pytest.mark.asyncio
async def test_a_new_reservation_never_gets_the_mirrors_description(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """The takeover of a mirrored row keeps the source's text on the row. A save
    of only a tag must not put it on the reservation; a text the caller types
    still goes there."""
    r = await _mirror_rig(db_session)
    static_id = await _reserve(client, r, await _scope(db_session, r))
    row = await _row(db_session, r, ADDRS[0])
    assert row is not None and row.status == "static_dhcp" and row.description
    ip_id = str(row.id)

    async def saved(body: dict[str, object]) -> str:
        resp = await client.put(f"/api/v1/ipam/addresses/{ip_id}", json=body, headers=r.headers)
        assert resp.status_code == 200, resp.text
        db_session.expire_all()
        st = await db_session.get(DHCPStaticAssignment, uuid.UUID(static_id))
        assert st is not None and st.deleted_at is None
        return st.description or ""

    assert await saved({"tags": {"rack": "b4"}}) == ""
    assert await saved({"description": "by the door"}) == "by the door"


@pytest.mark.asyncio
async def test_importing_an_older_export_twice_keeps_the_reservation(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """The engine's text in the file is a minute old, and after the first
    import the row no longer reads what the file says."""
    rig = await _rig(client, db_session)
    csv = f"address,hostname,status,description\n{A},c0,docker-container,x (Up 1 minute)\n"
    for _ in range(2):
        r = await client.post(
            "/api/v1/ipam/import/addresses/commit",
            headers=rig.h,
            files={"file": ("a.csv", csv.encode(), "text/csv")},
            data={"subnet_id": str(rig.subnet_id), "strategy": "overwrite"},
        )
        assert r.status_code == 200, r.text
        assert r.json()["updated"] == 1, r.text
        assert "was not applied" in " ".join(r.json()["dhcp_warnings"])
        db_session.expire_all()
        await rig.assert_reserved()
        (st,) = await rig.statics()
        assert st.description == ""


@pytest.mark.parametrize("change", [{"description": "mine"}, {"tags": {"a": "b"}}])
@pytest.mark.asyncio
async def test_bulk_edit_says_why_a_reservation_did_not_take_the_text(
    client: AsyncClient, db_session: AsyncSession, change: dict[str, object]
) -> None:
    rig = await _rig(client, db_session)
    headers = await _user(rig.db, _IPAM_ONLY)
    row_id = (await rig.row()).id
    r = await client.post(
        "/api/v1/ipam/addresses/bulk-edit",
        headers=headers,
        json={"ip_ids": [str(row_id)], "changes": change},
    )
    assert r.status_code == 200, r.text
    refused = [w for w in r.json()["warnings"] if "permission" in w and A in w]
    assert len(refused) == (1 if "description" in change else 0), r.text
    (st,) = await rig.statics()
    assert st.description == ""
