"""DNS Zone "None" holds for an address with a DHCP reservation (#6421).

Allocate IP with None, a later edit of the reservation from either side, a
move and a Trash round trip publish nothing; a new reservation, a new name
and a zone picked later still publish.
"""

from __future__ import annotations

import json
import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.auth import User
from app.models.dhcp import DHCPScope, DHCPServer, DHCPServerGroup, DHCPStaticAssignment
from app.models.dns import DNSRecord, DNSServer, DNSServerGroup, DNSZone
from app.models.ipam import IPAddress, IPBlock, IPSpace, Subnet

pytestmark = pytest.mark.asyncio

_PREFIX = "10.64.5"


async def _setup(client: AsyncClient, db: AsyncSession) -> tuple[dict[str, str], str, str, DNSZone]:
    """A subnet with a primary zone, an additional one, a reverse zone and one
    DHCP scope; returns (headers, subnet_id, scope_id, primary zone)."""
    user = User(
        username=f"u6421-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.test",
        display_name="admin",
        hashed_password=hash_password("password123"),
        is_superadmin=True,
    )
    user.groups = []
    db.add(user)
    dns = DNSServerGroup(name=f"g6421-{uuid.uuid4().hex[:6]}")
    dhcp = DHCPServerGroup(name=f"d6421-{uuid.uuid4().hex[:6]}")
    db.add_all([dns, dhcp])
    await db.flush()
    db.add(
        DNSServer(
            group_id=dns.id,
            driver="bind9",
            host="10.9.9.9",
            name=f"ns-{uuid.uuid4().hex[:6]}",
            is_primary=True,
            is_enabled=True,
        )
    )
    db.add(
        DHCPServer(
            name=f"k-{uuid.uuid4().hex[:6]}",
            driver="kea",
            host="127.0.0.1",
            port=67,
            server_group_id=dhcp.id,
        )
    )
    zones = [
        DNSZone(
            group_id=dns.id,
            name=name,
            zone_type="primary",
            kind=kind,
            primary_ns="ns1.example.",
            admin_email="admin.example.",
        )
        for name, kind in (
            (f"d{uuid.uuid4().hex[:6]}.example.", "forward"),
            (f"x{uuid.uuid4().hex[:6]}.example.", "forward"),
            ("5.64.10.in-addr.arpa.", "reverse"),
        )
    ]
    db.add_all(zones)
    space = IPSpace(name=f"sp6421-{uuid.uuid4().hex[:8]}", description="")
    db.add(space)
    await db.flush()
    block = IPBlock(space_id=space.id, network="10.64.0.0/16", name="b")
    db.add(block)
    await db.commit()
    headers = {"Authorization": f"Bearer {create_access_token(str(user.id))}"}
    resp = await client.post(
        "/api/v1/ipam/subnets",
        headers=headers,
        json={
            "space_id": str(space.id),
            "block_id": str(block.id),
            "network": f"{_PREFIX}.0/24",
            "dns_group_id": str(dns.id),
            "dns_zone_id": str(zones[0].id),
            "dns_additional_zone_ids": [str(zones[1].id)],
            "skip_reverse_zone": True,
        },
    )
    assert resp.status_code == 201, resp.text
    subnet_id = str(resp.json()["id"])
    scope = DHCPScope(group_id=dhcp.id, subnet_id=uuid.UUID(subnet_id), name="s", is_active=True)
    db.add(scope)
    await db.commit()
    return headers, subnet_id, str(scope.id), zones[0]


async def _published(db: AsyncSession) -> list[tuple[str, str]]:
    """Every A / PTR in any zone, the subnet's gateway aside."""
    rows = (
        await db.execute(
            select(DNSRecord.record_type, DNSRecord.name)
            .join(IPAddress, IPAddress.id == DNSRecord.ip_address_id)
            .where(DNSRecord.record_type.in_(("A", "PTR")))
            .where(IPAddress.address != f"{_PREFIX}.1")
            .execution_options(populate_existing=True)
        )
    ).all()
    return sorted((str(t), str(n)) for t, n in rows)


def _host(name: str) -> list[tuple[str, str]]:
    """The A and PTR of the address at .20 under ``name``."""
    return [("A", name), ("PTR", "20")]


async def _allocate(
    client: AsyncClient, headers: dict[str, str], subnet_id: str, **extra: object
) -> str:
    body: dict[str, object] = {
        "address": f"{_PREFIX}.20",
        "hostname": "mgmt-01",
        "status": "static_dhcp",
        "mac_address": "02:64:21:00:00:01",
    }
    body.update(extra)
    resp = await client.post(
        f"/api/v1/ipam/subnets/{subnet_id}/addresses", headers=headers, json=body
    )
    assert resp.status_code == 201, resp.text
    return str(resp.json()["id"])


async def _reservation(db: AsyncSession, scope_id: str) -> str:
    st = (
        await db.execute(
            select(DHCPStaticAssignment).where(DHCPStaticAssignment.scope_id == uuid.UUID(scope_id))
        )
    ).scalar_one()
    return str(st.id)


async def _put(client: AsyncClient, headers: dict[str, str], url: str, body: dict) -> None:
    resp = await client.put(url, headers=headers, json=body)
    assert resp.status_code == 200, resp.text


@pytest.mark.parametrize("route", ["addresses", "next"])
async def test_allocated_with_none_and_a_reservation_publishes_nothing(
    client: AsyncClient, db_session: AsyncSession, route: str
) -> None:
    headers, subnet_id, scope_id, _ = await _setup(client, db_session)
    if route == "addresses":
        await _allocate(client, headers, subnet_id, dns_zone_id="")
    else:
        resp = await client.post(
            f"/api/v1/ipam/subnets/{subnet_id}/next",
            headers=headers,
            json={
                "hostname": "mgmt-01",
                "status": "static_dhcp",
                "mac_address": "02:64:21:00:00:01",
                "dns_zone_id": "",
            },
        )
        assert resp.status_code == 201, resp.text
    assert await _reservation(db_session, scope_id)
    assert await _published(db_session) == []


@pytest.mark.parametrize(
    "change",
    [
        {"description": "rack 4"},
        {"mac_address": "02:64:21:00:00:02"},
        {"client_id": "abc"},
        {"ip_address": f"{_PREFIX}.30"},
    ],
    ids=["description", "mac", "client-id", "move"],
)
async def test_editing_the_reservation_keeps_the_address_out(
    client: AsyncClient, db_session: AsyncSession, change: dict
) -> None:
    headers, subnet_id, scope_id, _ = await _setup(client, db_session)
    ip_id = await _allocate(client, headers, subnet_id)
    static_id = await _reservation(db_session, scope_id)
    assert await _published(db_session), "control: an ordinary reservation is published"
    await _put(client, headers, f"/api/v1/ipam/addresses/{ip_id}", {"dns_zone_id": None})
    assert await _published(db_session) == []

    await _put(client, headers, f"/api/v1/dhcp/statics/{static_id}", change)

    assert await _published(db_session) == []


async def test_none_and_a_description_in_one_save_and_in_bulk_edit(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, subnet_id, _, _ = await _setup(client, db_session)
    ip_id = await _allocate(client, headers, subnet_id)
    url = f"/api/v1/ipam/addresses/{ip_id}"

    await _put(client, headers, url, {"dns_zone_id": None, "description": "one"})
    assert await _published(db_session) == []
    await _put(client, headers, url, {"description": "two", "mac_address": "02:64:21:00:00:03"})
    assert await _published(db_session) == []

    resp = await client.post(
        "/api/v1/ipam/addresses/bulk-edit",
        headers=headers,
        json={"ip_ids": [ip_id], "changes": {"dns_zone_id": "", "description": "three"}},
    )
    assert resp.status_code == 200, resp.text
    assert await _published(db_session) == []


async def test_a_zone_picked_later_and_a_new_name_still_publish(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, subnet_id, scope_id, zone = await _setup(client, db_session)
    ip_id = await _allocate(client, headers, subnet_id, dns_zone_id="")
    static_id = await _reservation(db_session, scope_id)

    await _put(client, headers, f"/api/v1/ipam/addresses/{ip_id}", {"dns_zone_id": str(zone.id)})
    assert await _published(db_session) == _host("mgmt-01")

    await _put(client, headers, f"/api/v1/ipam/addresses/{ip_id}", {"dns_zone_id": None})
    await _put(client, headers, f"/api/v1/dhcp/statics/{static_id}", {"hostname": "mgmt-02"})
    assert await _published(db_session) == _host("mgmt-02")


async def test_a_new_reservation_on_the_dhcp_page_publishes(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, subnet_id, scope_id, _ = await _setup(client, db_session)
    await _allocate(client, headers, subnet_id, status="allocated", dns_zone_id="")
    assert await _published(db_session) == []

    resp = await client.post(
        f"/api/v1/dhcp/scopes/{scope_id}/statics",
        headers=headers,
        json={
            "ip_address": f"{_PREFIX}.20",
            "mac_address": "02:64:21:00:00:01",
            "hostname": "mgmt-01",
        },
    )

    assert resp.status_code == 201, resp.text
    assert await _published(db_session) == _host("mgmt-01")


@pytest.mark.parametrize("kept_out", [True, False], ids=["none", "published"])
async def test_a_scope_restored_from_the_trash(
    client: AsyncClient, db_session: AsyncSession, kept_out: bool
) -> None:
    headers, subnet_id, scope_id, _ = await _setup(client, db_session)
    await _allocate(client, headers, subnet_id, **({"dns_zone_id": ""} if kept_out else {}))

    resp = await client.delete(f"/api/v1/dhcp/scopes/{scope_id}", headers=headers)
    assert resp.status_code == 204, resp.text
    resp = await client.post(f"/api/v1/admin/trash/dhcp_scope/{scope_id}/restore", headers=headers)
    assert resp.status_code == 200, resp.text

    row = (
        await db_session.execute(
            select(IPAddress)
            .where(IPAddress.subnet_id == uuid.UUID(subnet_id))
            .where(IPAddress.address == f"{_PREFIX}.20")
            .execution_options(populate_existing=True)
        )
    ).scalar_one()
    assert row.status == "static_dhcp"
    assert await _published(db_session) == ([] if kept_out else _host("mgmt-01"))
    assert await db_session.get(Subnet, uuid.UUID(subnet_id)) is not None


@pytest.mark.parametrize("rename", [False, True], ids=["same-name", "renamed"])
async def test_an_overwriting_import_leaves_an_address_kept_out(
    client: AsyncClient, db_session: AsyncSession, rename: bool
) -> None:
    headers, subnet_id, _, _ = await _setup(client, db_session)
    await _allocate(
        client, headers, subnet_id, status="allocated", mac_address=None, dns_zone_id=""
    )
    name = "mgmt-09" if rename else "mgmt-01"
    csv = f"address,hostname,description\n{_PREFIX}.20,{name},corrected\n"

    resp = await client.post(
        "/api/v1/ipam/import/addresses/commit",
        headers=headers,
        files={"file": ("a.csv", csv.encode(), "text/csv")},
        data={"subnet_id": subnet_id, "strategy": "overwrite"},
    )

    assert resp.status_code == 200, resp.text
    assert await _published(db_session) == (_host("mgmt-09") if rename else [])


async def test_an_imported_new_reservation_publishes(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """A DHCP import makes new reservations: an address that was in IPAM with
    nothing in DNS is published, as the preview says it will be."""
    headers, subnet_id, scope_id, _ = await _setup(client, db_session)
    await _allocate(
        client, headers, subnet_id, status="allocated", mac_address=None, dns_zone_id=""
    )
    scope = await db_session.get(DHCPScope, uuid.UUID(scope_id))
    assert scope is not None
    group_id = str(scope.group_id)
    subnet = await db_session.get(Subnet, uuid.UUID(subnet_id))
    assert subnet is not None
    resp = await client.delete(
        f"/api/v1/dhcp/scopes/{scope_id}?permanent=true", headers=headers
    )
    assert resp.status_code == 204, resp.text
    cidr = f"{_PREFIX}.0/24"
    reservation = {
        "ip-address": f"{_PREFIX}.20",
        "hw-address": "02:64:21:00:00:01",
        "hostname": "mgmt-01",
    }
    conf = json.dumps({"Dhcp4": {"subnet4": [{"subnet": cidr, "reservations": [reservation]}]}})
    target = {"target_group_id": group_id, "ipam_space_id": str(subnet.space_id)}
    preview = await client.post(
        "/api/v1/dhcp/import/kea/preview",
        headers=headers,
        files={"file": ("kea.conf", conf.encode(), "application/json")},
        data=target,
    )
    assert preview.status_code == 200, preview.text

    resp = await client.post(
        "/api/v1/dhcp/import/kea/commit",
        headers=headers,
        json={**target, "plan": preview.json(), "conflict_actions": {}},
    )

    assert resp.status_code == 200, resp.text
    assert await _published(db_session) == _host("mgmt-01")
