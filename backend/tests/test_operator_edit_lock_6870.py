"""What an operator writes on a mirrored address holds, however they wrote it
(#6870).

A mirror leaves a row's host name, status and description alone, and keeps the
row when the source is gone, once ``user_modified_at`` is set. Edit address set
it; Bulk edit, the address import, Mark as Orphan and others did not.
"""

from __future__ import annotations

import ast
import pathlib
import uuid
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dhcp import DHCPScope, DHCPServerGroup, DHCPStaticAssignment
from app.models.dns import DNSRecord, DNSServer, DNSServerGroup, DNSZone
from app.models.docker import DockerHost
from app.models.ipam import IPAddress, Subnet
from app.models.unifi import UnifiController
from app.services.dhcp.static_ipam import detach_ipam_for_static
from app.services.docker.reconcile import reconcile_host
from app.services.firewall_mirror import (
    FORTINET_OWNER,
    MirrorAddress,
    MirrorSummary,
    apply_addresses,
)
from app.services.ipam.operator_edit import edit_snapshot, stamp_operator_edit
from app.services.netbox_import.canonical import ImportedAddress
from app.services.netbox_import.commit import _Actor, _commit_address
from app.services.proxmox.reconcile import ReconcileSummary as ProxmoxSummary
from app.services.proxmox.reconcile import _apply_addresses as proxmox_addresses
from app.services.proxmox.reconcile import _DesiredAddress as ProxmoxAddress
from app.services.unifi.reconcile import ReconcileSummary as UnifiSummary
from app.services.unifi.reconcile import _apply_addresses as unifi_addresses
from app.services.unifi.reconcile import _DesiredAddress as UnifiAddress
from tests.test_docker_reconcile import (
    _engine,
    _make_block,
    _make_host,
    _make_space,
    _patch_client,
)
from tests.test_fortinet_reconcile import _make_fw
from tests.test_ipam_populate_from_dns_2251 import _user
from tests.test_proxmox_reconcile import _make_node

NETWORKS = [("n", "10.68.0.0/24", "10.68.0.1")]
ADDRS = [f"10.68.0.{n}" for n in (11, 12)]
SOURCE = ("docker-container", "c0")


class _Rig:
    headers: dict[str, str]
    host: DockerHost
    subnet_id: uuid.UUID
    space_id: uuid.UUID


async def _sync(db: AsyncSession, r: _Rig, addrs: list[str] = ADDRS) -> None:
    containers = [(f"c{ADDRS.index(a)}", "n", a) for a in addrs]
    await db.refresh(r.host)
    with _patch_client(_engine(NETWORKS, containers)):
        summary = await reconcile_host(db, r.host)
    assert summary.ok, summary.error
    db.expire_all()


async def _rig(db: AsyncSession) -> _Rig:
    r = _Rig()
    r.headers = await _user(db)
    space = await _make_space(db)
    await _make_block(db, space, "10.0.0.0/8")
    r.space_id = space.id
    r.host = await _make_host(db, space, mirror_containers=True)
    await db.commit()
    await _sync(db, r)
    r.subnet_id = (
        await db.execute(select(Subnet.id).where(Subnet.space_id == r.space_id))
    ).scalar_one()
    return r


async def _row(db: AsyncSession, r: _Rig, address: str) -> IPAddress | None:
    return (
        await db.execute(
            select(IPAddress)
            .where(IPAddress.subnet_id == r.subnet_id, IPAddress.address == address)
            .execution_options(populate_existing=True)
        )
    ).scalar_one_or_none()


def _values(row: IPAddress) -> tuple[str, str, str]:
    return row.status, row.hostname or "", row.description or ""


async def _import(client: AsyncClient, r: _Rig, csv: str) -> dict[str, Any]:
    resp = await client.post(
        "/api/v1/ipam/import/addresses/commit",
        headers=r.headers,
        files={"file": ("a.csv", csv.encode(), "text/csv")},
        data={"subnet_id": str(r.subnet_id), "strategy": "overwrite"},
    )
    assert resp.status_code == 200, resp.text
    return resp.json()


async def _write(client: AsyncClient, db: AsyncSession, r: _Rig, how: str) -> None:
    row = await _row(db, r, ADDRS[0])
    assert row is not None
    ip_id = str(row.id)
    if how == "bulk":
        resp = await client.post(
            "/api/v1/ipam/addresses/bulk-edit",
            headers=r.headers,
            json={"ip_ids": [ip_id], "changes": {"status": "reserved", "description": "billing"}},
        )
        assert resp.status_code == 200, resp.text
    else:
        await _import(client, r, f"address,status,description\n{ADDRS[0]},reserved,billing\n")


@pytest.mark.asyncio
@pytest.mark.parametrize("how", ["bulk", "import"])
async def test_a_bulk_write_survives_the_sync_and_the_source(
    client: AsyncClient, db_session: AsyncSession, how: str
) -> None:
    r = await _rig(db_session)
    await _write(client, db_session, r, how)
    written = _values(await _row(db_session, r, ADDRS[0]))
    assert written[0] == "reserved" and written[2] == "billing"

    await _sync(db_session, r)
    assert _values(await _row(db_session, r, ADDRS[0])) == written
    await _sync(db_session, r, [])
    kept = await _row(db_session, r, ADDRS[0])
    assert kept is not None and _values(kept) == written
    # The one nobody touched went with its container.
    assert await _row(db_session, r, ADDRS[1]) is None


@pytest.mark.asyncio
async def test_a_netbox_overwrite_survives_the_sync(db_session: AsyncSession) -> None:
    r = await _rig(db_session)
    result = await _commit_address(
        db_session,
        imported=ImportedAddress(address=ADDRS[0], status="reserved", description="billing"),
        action="overwrite",
        actor=_Actor(id=None, display_name="admin", auth_source="local"),
        now=datetime.now(UTC),
        space_id=r.space_id,
    )
    assert result.error is None, result.error
    await db_session.commit()
    await _sync(db_session, r, [])
    kept = await _row(db_session, r, ADDRS[0])
    assert kept is not None and _values(kept)[::2] == ("reserved", "billing")


@pytest.mark.asyncio
async def test_a_name_picked_from_dns_survives_the_sync(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    r = await _rig(db_session)
    zone = await _give_zone(db_session, r)
    db_session.add(
        DNSRecord(
            zone_id=zone.id,
            name="picked",
            fqdn=f"picked.{zone.name.rstrip('.')}",
            record_type="A",
            value=ADDRS[0],
            auto_generated=False,
        )
    )
    await db_session.commit()
    body: dict[str, Any] = {"subnet_id": str(r.subnet_id), "zone_ids": [str(zone.id)]}
    preview = await client.post("/api/v1/ipam/import/dns/preview", headers=r.headers, json=body)
    assert preview.status_code == 200, preview.text
    item = next(i for i in preview.json()["items"] if i["address"] == ADDRS[0])
    assert item["category"] == "conflict", item
    body["resolutions"] = {ADDRS[0]: item["records"][0]["id"]}
    resp = await client.post("/api/v1/ipam/import/dns/commit", headers=r.headers, json=body)
    assert resp.status_code == 200, resp.text
    await _sync(db_session, r)
    assert (await _row(db_session, r, ADDRS[0])).hostname == "picked"


@pytest.mark.asyncio
async def test_a_tag_or_an_unchanged_value_locks_nothing(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    r = await _rig(db_session)
    row = await _row(db_session, r, ADDRS[0])
    status, hostname, description = _values(row)
    for changes in ({"tags": {"team": "billing"}}, {"description": description}):
        resp = await client.post(
            "/api/v1/ipam/addresses/bulk-edit",
            headers=r.headers,
            json={"ip_ids": [str(row.id)], "changes": changes},
        )
        assert resp.status_code == 200, resp.text
    await _import(client, r, f"address,hostname,description\n{ADDRS[0]},{hostname},{description}\n")
    assert (await _row(db_session, r, ADDRS[0])).user_modified_at is None
    await _sync(db_session, r, [])
    assert await _row(db_session, r, ADDRS[0]) is None


def test_the_same_mac_written_another_way_is_no_edit() -> None:
    row = IPAddress(mac_address="02:00:5e:00:00:0a", hostname=None, description="")
    row.auto_from_lease = False
    before = edit_snapshot(row)
    row.mac_address, row.hostname = "02-00-5E-00-00-0A", ""
    assert stamp_operator_edit(row, before) is False
    row.hostname = "Web1"
    assert stamp_operator_edit(row, before) is True


async def _give_zone(db: AsyncSession, r: _Rig) -> DNSZone:
    group = DNSServerGroup(name=f"g6870-{uuid.uuid4().hex[:6]}")
    db.add(group)
    await db.flush()
    db.add(
        DNSServer(
            group_id=group.id,
            driver="bind9",
            host="10.9.9.9",
            name=f"ns-{uuid.uuid4().hex[:6]}",
            is_primary=True,
            is_enabled=True,
        )
    )
    zone = DNSZone(
        group_id=group.id,
        name=f"z{uuid.uuid4().hex[:6]}.test.",
        zone_type="primary",
        kind="forward",
        primary_ns="ns1.x.test.",
        admin_email="a.x.test.",
    )
    db.add(zone)
    await db.flush()
    subnet = await db.get(Subnet, r.subnet_id)
    assert subnet is not None
    subnet.dns_inherit_settings = False
    subnet.dns_group_ids = [str(group.id)]
    subnet.dns_zone_id = str(zone.id)
    await db.commit()
    await db.refresh(zone)
    db.expunge(zone)  # readable after a sync expires the session
    return zone


async def _a_records(db: AsyncSession, zone: DNSZone) -> list[str]:
    res = await db.execute(
        select(DNSRecord.value)
        .where(DNSRecord.zone_id == zone.id, DNSRecord.record_type == "A")
        .execution_options(populate_existing=True)
    )
    return sorted(res.scalars().all())


@pytest.mark.asyncio
@pytest.mark.parametrize("bulk", [False, True])
async def test_an_orphan_stays_one_and_restores_with_its_records(
    client: AsyncClient, db_session: AsyncSession, bulk: bool
) -> None:
    r = await _rig(db_session)
    zone = await _give_zone(db_session, r)
    ip_id = str((await _row(db_session, r, ADDRS[0])).id)
    # Publish the name the mirror gave the row.
    resp = await client.put(
        f"/api/v1/ipam/addresses/{ip_id}",
        headers=r.headers,
        json={"dns_zone_id": str(zone.id), "force": True},
    )
    assert resp.status_code == 200, resp.text
    assert await _a_records(db_session, zone) == [ADDRS[0]]
    assert (await _row(db_session, r, ADDRS[0])).user_modified_at is None

    if bulk:
        resp = await client.post(
            "/api/v1/ipam/addresses/bulk-delete", headers=r.headers, json={"ip_ids": [ip_id]}
        )
        assert resp.status_code == 200, resp.text
    else:
        resp = await client.delete(f"/api/v1/ipam/addresses/{ip_id}", headers=r.headers)
        assert resp.status_code == 204, resp.text
    await _sync(db_session, r)
    assert (await _row(db_session, r, ADDRS[0])).status == "orphan"
    assert await _a_records(db_session, zone) == []
    await _sync(db_session, r, [])
    assert (await _row(db_session, r, ADDRS[0])).status == "orphan"

    # Restore, as the list's button sends it.
    resp = await client.put(
        f"/api/v1/ipam/addresses/{ip_id}", headers=r.headers, json={"status": "allocated"}
    )
    assert resp.status_code == 200, resp.text
    assert await _a_records(db_session, zone) == [ADDRS[0]]
    await _sync(db_session, r)
    restored = await _row(db_session, r, ADDRS[0])
    assert _values(restored)[:2] == ("allocated", SOURCE[1])


@pytest.mark.asyncio
async def test_a_reservation_holds_and_releasing_it_gives_the_row_back(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    r = await _rig(db_session)
    group = DHCPServerGroup(name=f"g-{uuid.uuid4().hex[:6]}")
    db_session.add(group)
    await db_session.flush()
    scope = DHCPScope(group_id=group.id, subnet_id=r.subnet_id, name="sc", address_family="ipv4")
    db_session.add(scope)
    await db_session.commit()
    scope_id = scope.id

    resp = await client.post(
        f"/api/v1/dhcp/scopes/{scope_id}/statics",
        headers=r.headers,
        json={
            "ip_address": ADDRS[0],
            "mac_address": "02:00:5e:00:00:0a",
            "hostname": "printer",
            "force": True,
        },
    )
    assert resp.status_code == 201, resp.text
    sid = resp.json()["id"]
    await _sync(db_session, r)
    assert _values(await _row(db_session, r, ADDRS[0]))[:2] == ("static_dhcp", "printer")

    resp = await client.delete(f"/api/v1/dhcp/statics/{sid}", headers=r.headers)
    assert resp.status_code == 204, resp.text
    assert (await _row(db_session, r, ADDRS[0])).user_modified_at is None
    await _sync(db_session, r, [])
    assert await _row(db_session, r, ADDRS[0]) is None


async def _scope(db: AsyncSession, r: _Rig) -> uuid.UUID:
    group = DHCPServerGroup(name=f"g-{uuid.uuid4().hex[:6]}")
    db.add(group)
    await db.flush()
    scope = DHCPScope(group_id=group.id, subnet_id=r.subnet_id, name="sc", address_family="ipv4")
    db.add(scope)
    await db.commit()
    return scope.id


async def _reserve(client: AsyncClient, r: _Rig, scope_id: uuid.UUID) -> str:
    resp = await client.post(
        f"/api/v1/dhcp/scopes/{scope_id}/statics",
        headers=r.headers,
        json={
            "ip_address": ADDRS[0],
            "mac_address": "02:00:5e:00:00:0a",
            "hostname": "printer",
            "force": True,
        },
    )
    assert resp.status_code == 201, resp.text
    return resp.json()["id"]


async def _release(client: AsyncClient, r: _Rig, static_id: str) -> None:
    resp = await client.delete(f"/api/v1/dhcp/statics/{static_id}", headers=r.headers)
    assert resp.status_code == 204, resp.text


@pytest.mark.asyncio
async def test_an_orphan_reserved_and_released_is_not_offered_as_free(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    r = await _rig(db_session)
    scope_id = await _scope(db_session, r)
    ip_id = str((await _row(db_session, r, ADDRS[0])).id)
    resp = await client.delete(f"/api/v1/ipam/addresses/{ip_id}", headers=r.headers)
    assert resp.status_code == 204, resp.text
    await _release(client, r, await _reserve(client, r, scope_id))
    await _sync(db_session, r)
    assert (await _row(db_session, r, ADDRS[0])).status == "allocated"


@pytest.mark.asyncio
async def test_a_source_that_goes_while_reserved_leaves_no_ghost_on_release(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    r = await _rig(db_session)
    scope_id = await _scope(db_session, r)
    static_id = await _reserve(client, r, scope_id)
    await _sync(db_session, r, [])
    assert _values(await _row(db_session, r, ADDRS[0]))[:2] == ("static_dhcp", "printer")
    await _release(client, r, static_id)
    freed = await _row(db_session, r, ADDRS[0])
    assert freed is not None
    assert (freed.status, freed.hostname or "", freed.user_modified_at) == ("available", "", None)


@pytest.mark.asyncio
async def test_a_text_typed_while_reserved_does_not_bring_back_a_gone_host(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """#6908: the edit moves the lock's time, but the source has gone all the same."""
    r = await _rig(db_session)
    scope_id = await _scope(db_session, r)
    static_id = await _reserve(client, r, scope_id)
    await _sync(db_session, r, [])
    ip_id = str((await _row(db_session, r, ADDRS[0])).id)
    resp = await client.put(
        f"/api/v1/ipam/addresses/{ip_id}", headers=r.headers, json={"description": "my own text"}
    )
    assert resp.status_code == 200, resp.text
    await _release(client, r, static_id)
    assert _values(await _row(db_session, r, ADDRS[0])) == ("available", "", "my own text")


@pytest.mark.parametrize("release_first", [True, False])
@pytest.mark.asyncio
async def test_a_written_free_row_is_free_again_after_a_reservation_in_between(
    client: AsyncClient, db_session: AsyncSession, release_first: bool
) -> None:
    """#6908: a reservation's takeover and release are no choice of a status."""
    r = await _rig(db_session)
    scope_id = await _scope(db_session, r)
    await _sync(db_session, r, [])
    db_session.add(
        IPAddress(subnet_id=r.subnet_id, address=ADDRS[0], status="available", description="spare")
    )
    await db_session.commit()
    await _sync(db_session, r)
    assert (await _row(db_session, r, ADDRS[0])).status == "docker-container"
    static_id = await _reserve(client, r, scope_id)
    if release_first:
        await _release(client, r, static_id)
        assert (await _row(db_session, r, ADDRS[0])).status == "docker-container"
        await _sync(db_session, r, [])
    else:
        await _sync(db_session, r, [])
        await _release(client, r, static_id)
    row = await _row(db_session, r, ADDRS[0])
    assert row is not None and row.docker_host_id is None
    assert (row.status, row.description) == ("available", "spare")


@pytest.mark.parametrize("source_stays", [True, False])
@pytest.mark.asyncio
async def test_a_host_that_comes_to_a_reserved_address_gets_the_row_on_release(
    client: AsyncClient, db_session: AsyncSession, source_stays: bool
) -> None:
    """#6908: the reservation first, its host after it."""
    r = await _rig(db_session)
    scope_id = await _scope(db_session, r)
    await _sync(db_session, r, [])
    static_id = await _reserve(client, r, scope_id)
    await _sync(db_session, r)
    row = await _row(db_session, r, ADDRS[0])
    assert _values(row)[:2] == ("static_dhcp", "printer") and row.user_modified_at is not None
    if not source_stays:
        await _sync(db_session, r, [])
    await _release(client, r, static_id)
    row = await _row(db_session, r, ADDRS[0])
    assert row.user_modified_at is None
    assert (row.status == "available") is not source_stays

    await _sync(db_session, r)
    row = await _row(db_session, r, ADDRS[0])
    assert _values(row)[:2] == SOURCE
    await _sync(db_session, r, [])
    assert await _row(db_session, r, ADDRS[0]) is None


@pytest.mark.asyncio
async def test_a_release_keeps_the_lock_an_edit_set_before_the_reservation(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    r = await _rig(db_session)
    scope_id = await _scope(db_session, r)
    await _write(client, db_session, r, "bulk")
    before = (await _row(db_session, r, ADDRS[0])).user_modified_at
    await _release(client, r, await _reserve(client, r, scope_id))
    row = await _row(db_session, r, ADDRS[0])
    assert row.user_modified_at == before and row.status == "reserved"


@pytest.mark.asyncio
async def test_a_deleted_and_restored_scope_still_gives_the_row_back(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    r = await _rig(db_session)
    scope_id = await _scope(db_session, r)
    await _reserve(client, r, scope_id)
    resp = await client.delete(f"/api/v1/dhcp/scopes/{scope_id}", headers=r.headers)
    assert resp.status_code == 204, resp.text
    row = await _row(db_session, r, ADDRS[0])
    assert (row.status, row.user_modified_at) == ("docker-container", None)
    batches = await client.get("/api/v1/admin/trash", headers=r.headers)
    batch = next(i for i in batches.json()["items"] if i["type"] == "dhcp_scope")
    resp = await client.post(
        f"/api/v1/admin/trash/dhcp_scope/{batch['id']}/restore", headers=r.headers
    )
    assert resp.status_code == 200, resp.text
    await _sync(db_session, r)
    assert _values(await _row(db_session, r, ADDRS[0]))[:2] == ("static_dhcp", "printer")
    resp = await client.delete(f"/api/v1/dhcp/scopes/{scope_id}", headers=r.headers)
    assert resp.status_code == 204, resp.text
    await _sync(db_session, r, [])
    assert await _row(db_session, r, ADDRS[0]) is None


@pytest.mark.asyncio
async def test_hold_as_reserved_survives_the_sync(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    # No endpoint asks for ``reserved`` today, so the service is called.
    r = await _rig(db_session)
    static_id = await _reserve(client, r, await _scope(db_session, r))
    st = await db_session.get(DHCPStaticAssignment, uuid.UUID(static_id))
    assert st is not None
    await detach_ipam_for_static(db_session, st, to_status="reserved")
    await db_session.delete(st)
    await db_session.commit()
    await _sync(db_session, r)
    await _sync(db_session, r, [])
    held = await _row(db_session, r, ADDRS[0])
    assert held is not None and held.status == "reserved"


@pytest.mark.asyncio
async def test_importing_the_export_unchanged_locks_nothing(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    r = await _rig(db_session)
    resp = await client.get(
        "/api/v1/ipam/export",
        headers=r.headers,
        params={"subnet_id": str(r.subnet_id), "format": "csv", "include_addresses": "true"},
    )
    assert resp.status_code == 200, resp.text
    result = await _import(client, r, resp.text)
    assert result["updated"] >= len(ADDRS), result
    locked = select(IPAddress.address).where(IPAddress.user_modified_at.is_not(None))
    assert (await db_session.execute(locked)).scalars().all() == []


async def _owner(db: AsyncSession, fk: str, space_id: uuid.UUID) -> uuid.UUID:
    space: Any = SimpleNamespace(id=space_id)
    if fk == "fortinet_firewall_id":
        target: Any = await _make_fw(db, space)
    elif fk == "proxmox_node_id":
        target = await _make_node(db, space)
    else:
        target = UnifiController(name=f"u-{uuid.uuid4().hex[:6]}", ipam_space_id=space_id)
        db.add(target)
        await db.flush()
    return target.id


def _mirror_writers() -> dict[str, Any]:
    async def firewall(db: AsyncSession, target: uuid.UUID, space: uuid.UUID, seen: bool) -> None:
        desired = [MirrorAddress(ADDRS[0], None, "seen", "as mirrored", auto_from_lease=False)]
        await apply_addresses(
            db, FORTINET_OWNER, target, space, desired if seen else [], MirrorSummary()
        )

    async def unifi(db: AsyncSession, target: uuid.UUID, space: uuid.UUID, seen: bool) -> None:
        node: Any = SimpleNamespace(id=target, ipam_space_id=space)
        desired = [UnifiAddress(ADDRS[0], "allocated", "seen", "as mirrored", None, None)]
        await unifi_addresses(db, node, desired if seen else [], UnifiSummary(ok=True))

    async def proxmox(db: AsyncSession, target: uuid.UUID, space: uuid.UUID, seen: bool) -> None:
        node: Any = SimpleNamespace(id=target, ipam_space_id=space)
        desired = [ProxmoxAddress(ADDRS[0], "proxmox-vm", "seen", "as mirrored")]
        await proxmox_addresses(db, node, desired if seen else [], ProxmoxSummary(ok=True))

    return {
        "fortinet_firewall_id": firewall,
        "unifi_controller_id": unifi,
        "proxmox_node_id": proxmox,
    }


@pytest.mark.asyncio
@pytest.mark.parametrize("fk", ["fortinet_firewall_id", "unifi_controller_id", "proxmox_node_id"])
async def test_other_mirrors_leave_a_bulk_write_alone(
    client: AsyncClient, db_session: AsyncSession, fk: str
) -> None:
    r = await _rig(db_session)
    await _sync(db_session, r, [])  # the Docker rows are not what is asked here
    target = await _owner(db_session, fk, r.space_id)
    row = IPAddress(subnet_id=r.subnet_id, address=ADDRS[0], status="allocated", **{fk: target})
    db_session.add(row)
    await db_session.commit()
    ip_id = str(row.id)
    resp = await client.post(
        "/api/v1/ipam/addresses/bulk-edit",
        headers=r.headers,
        json={"ip_ids": [ip_id], "changes": {"status": "reserved", "description": "billing"}},
    )
    assert resp.status_code == 200, resp.text
    mirror = _mirror_writers()[fk]
    for seen in (True, False):
        await mirror(db_session, target, r.space_id, seen)
        await db_session.commit()
        kept = await _row(db_session, r, ADDRS[0])
        assert kept is not None
        assert (kept.status, kept.description) == ("reserved", "billing")
    assert getattr(kept, fk) is None


# ── A new operator write path must stamp ──────────────────────────────

APP = pathlib.Path(__file__).resolve().parent.parent / "app"
_NAMES = {"ip", "ip_row", "ipam_row", "existing_ip", "row", "existing"}
_FIELDS = {"hostname", "status"}

# Functions that write an address row (or something named like one) and are not
# an operator's write of it. A new writer goes here only if no person typed or
# chose the value; otherwise it calls ``stamp_operator_edit``.
_NOT_AN_OPERATOR_EDIT = {
    # A NetID, block or gateway row of the LoRaWAN registry, not an address.
    "api/v1/lorawan/router.py": {"update_netid", "update_block", "update_gateway"},
    # What a DHCP server, a lease or DDNS reported.
    "api/v1/dhcp/agents.py": {"_ingest_lease_events", "_apply_lease_fields", "_hold_declined_row"}
    | {"agent_metrics"},
    "services/dhcp/pull_leases.py": {"_refresh_lease_owned_row", "_pull_leases_core"},
    "services/dns/ddns.py": {"_publish_ddns_name"},
    # A reservation's own mirror: the takeover locks a mirrored row itself, and
    # the rest release or settle what the reservation had written.
    "services/dhcp/static_ipam.py": {
        "upsert_ipam_for_static",
        "_give_back",
        "_take_row_back",
        "_keep_vacated_row",
        "_mirror_lease_onto",
        "_restore_operator_fields",
        "settle_planned_rows",
        "settle_moved_reservation",
        "settle_refused_reservation",
    },
    # Writes blocks and subnets only, never an address.
    "services/netbox_import/commit.py": {"_apply"},
    # A mirror claiming and releasing its rows (#6908).
    "services/integration_claim.py": {
        "claim_address",
        "_drop_released_identity",
        "_free_again",
        "release_vanished",
    },
    # The system's own rows and housekeeping.
    "services/e911/address_bindings.py": {"_free_row"},
    "services/ipam/address_create_rules.py": {"reclaim_available_row", "take_address_row"},
    "services/ipam/reverse_dns.py": {"populate_reverse_dns"},
    "services/ipam/subnet_placeholders.py": {"add_gateway_row"},
    "services/integration_ownership.py": {"release_outside_space"},
    "tasks/ipam_reservation_sweep.py": {"_sweep"},
    # Seen on the wire by a scan.
    "api/v1/nmap/router.py": {"stamp_discovered", "cancel_scan", "bulk_delete_scans"},
    # Not address rows, or a create of one. ``_restore_refused`` puts back what
    # its caller, which stamps, had changed.
    "api/v1/ipam/nat.py": {"update_nat_mapping"},
    "api/v1/bacnet/router.py": {"update_device"},
    "api/v1/dicom/router.py": {"update_ae"},
    "api/v1/e911/router.py": {"update_erl", "update_binding"},
    "services/dns/record_ops.py": {"_mark_applied"},
    "services/dhcp_import/commit.py": {"_commit_one_scope"},
    "services/ipam_io/importer.py": {"_commit_import", "_restore_refused"},
}


def _writes_a_row(fn: ast.AST) -> bool:
    for node in ast.walk(fn):
        targets: list[ast.expr] = []
        if isinstance(node, ast.Assign):
            targets = list(node.targets)
        elif isinstance(node, ast.AnnAssign | ast.AugAssign):
            targets = [node.target]
        for t in targets:
            for one in t.elts if isinstance(t, ast.Tuple) else [t]:
                if (
                    isinstance(one, ast.Attribute)
                    and one.attr in _FIELDS
                    and isinstance(one.value, ast.Name)
                    and one.value.id in _NAMES
                ):
                    return True
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "setattr"
            and isinstance(node.args[0], ast.Name)
            and node.args[0].id in _NAMES
        ):
            return True
    return False


def _stamps(fn: ast.AST) -> bool:
    return any(
        isinstance(n, ast.Call)
        and isinstance(n.func, ast.Name)
        and n.func.id == "stamp_operator_edit"
        for n in ast.walk(fn)
    )


def test_every_operator_writer_of_an_address_stamps_it() -> None:
    missing: list[str] = []
    for path in sorted(APP.rglob("*.py")):
        rel = path.relative_to(APP).as_posix()
        # The mirrors write what their source says.
        if rel.endswith("/reconcile.py") or rel == "services/firewall_mirror.py":
            continue
        tree = ast.parse(path.read_text())
        if not any(
            isinstance(n, ast.ImportFrom) and any(a.name == "IPAddress" for a in n.names)
            for n in ast.walk(tree)
        ):
            continue
        for fn in ast.walk(tree):
            if (
                isinstance(fn, ast.FunctionDef | ast.AsyncFunctionDef)
                and _writes_a_row(fn)
                and not _stamps(fn)
                and fn.name not in _NOT_AN_OPERATOR_EDIT.get(rel, set())
            ):
                missing.append(f"app/{rel}: {fn.name}")
    assert not missing, (
        "These write an address row's host name or status without "
        "stamp_operator_edit, so an integration's sync would take an operator's "
        f"write back (#6870): {missing}"
    )


@pytest.mark.parametrize("saved_first", [True, False])
@pytest.mark.asyncio
async def test_a_reservation_from_an_earlier_build_leaves_nothing_behind(
    client: AsyncClient, db_session: AsyncSession, saved_first: bool
) -> None:
    """#6908: a sync wrote the container's name and status under the reservation,
    and left its DNS name and MAC on the row."""
    r = await _rig(db_session)
    static_id = await _reserve(client, r, await _scope(db_session, r))
    st = await db_session.get(DHCPStaticAssignment, uuid.UUID(static_id))
    row = await _row(db_session, r, ADDRS[0])
    assert st is not None and row is not None
    st.ipam_metadata_snapshot = None
    row.status, row.hostname, row.user_modified_at = "docker-container", SOURCE[1], None
    row.fqdn = "printer.example.test"
    await db_session.commit()

    if saved_first:
        resp = await client.put(
            f"/api/v1/dhcp/statics/{static_id}", headers=r.headers, json={"description": "floor 2"}
        )
        assert resp.status_code == 200, resp.text
    await _release(client, r, static_id)
    row = await _row(db_session, r, ADDRS[0])
    assert row is not None and _values(row)[:2] == SOURCE
    assert (row.fqdn, row.mac_address, row.user_modified_at) == (None, None, None)


@pytest.mark.parametrize("mirrored", ["unifi-client", "reserved"])
@pytest.mark.asyncio
async def test_no_gone_host_comes_back_whatever_status_its_mirror_wrote(
    client: AsyncClient, db_session: AsyncSession, mirrored: str
) -> None:
    """#6908: a mirror also writes statuses that are in no list of its own."""
    r = await _rig(db_session)
    row = await _row(db_session, r, ADDRS[0])
    assert row is not None
    row.status, ip_id = mirrored, str(row.id)
    await db_session.commit()
    static_id = await _reserve(client, r, await _scope(db_session, r))
    await _sync(db_session, r, [])
    resp = await client.put(
        f"/api/v1/ipam/addresses/{ip_id}", headers=r.headers, json={"description": "my own text"}
    )
    assert resp.status_code == 200, resp.text
    await _release(client, r, static_id)
    assert _values(await _row(db_session, r, ADDRS[0])) == ("available", "", "my own text")
