"""Ansible dynamic-inventory endpoint tests (#67)."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.auth import User
from app.models.ipam import IPAddress, IPBlock, IPSpace, Subnet


async def _admin_token(db: AsyncSession) -> str:
    user = User(
        username=f"ans-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.test",
        display_name="Ansible Admin",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    db.add(user)
    await db.flush()
    return create_access_token(str(user.id))


async def _space_block_subnet(
    db: AsyncSession, *, space_name: str, block_name: str, subnet_name: str, cidr: str
) -> Subnet:
    space = IPSpace(name=space_name, description="")
    db.add(space)
    await db.flush()
    block = IPBlock(space_id=space.id, network="10.0.0.0/8", name=block_name)
    db.add(block)
    await db.flush()
    subnet = Subnet(
        space_id=space.id,
        block_id=block.id,
        network=cidr,
        name=subnet_name,
        total_ips=254,
    )
    db.add(subnet)
    await db.flush()
    return subnet


async def test_inventory_groups_hostvars(client: AsyncClient, db_session: AsyncSession) -> None:
    token = await _admin_token(db_session)
    subnet = await _space_block_subnet(
        db_session,
        space_name="Prod Space",
        block_name="Core Block",
        subnet_name="web-subnet",
        cidr="10.0.0.0/24",
    )
    db_session.add(
        IPAddress(
            subnet_id=subnet.id,
            address="10.0.0.5",
            status="allocated",
            role="host",
            hostname="web01",
            tags={"role": "web", "tier": "prod"},
            custom_fields={"env": "prod"},
        )
    )
    await db_session.commit()

    r = await client.get("/api/v1/ansible/inventory", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 200, r.text
    inv = r.json()

    # Host present under its hostname with ansible_host = the IP.
    hv = inv["_meta"]["hostvars"]
    assert "web01" in hv
    assert hv["web01"]["ansible_host"] == "10.0.0.5"
    assert hv["web01"]["spatium_space"] == "Prod Space"
    assert "web01" in inv["all"]["hosts"]

    # Grouped by space / block / subnet / tag / custom-field (names sanitised).
    assert "web01" in inv["space_Prod_Space"]["hosts"]
    assert "web01" in inv["block_Core_Block"]["hosts"]
    assert "web01" in inv["subnet_web_subnet"]["hosts"]
    # Tags are key+value (a JSONB dict) — grouped by both so distinct
    # values don't collide and values aren't dropped.
    assert "web01" in inv["tag_role_web"]["hosts"]
    assert "web01" in inv["tag_tier_prod"]["hosts"]
    assert hv["web01"]["spatium_tags"] == {"role": "web", "tier": "prod"}
    assert "web01" in inv["cf_env_prod"]["hosts"]


async def test_inventory_host_query_returns_single_hostvars(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    token = await _admin_token(db_session)
    subnet = await _space_block_subnet(
        db_session,
        space_name="S2",
        block_name="B2",
        subnet_name="s2",
        cidr="10.1.0.0/24",
    )
    db_session.add(
        IPAddress(
            subnet_id=subnet.id,
            address="10.1.0.9",
            status="allocated",
            role="host",
            hostname="h9",
        )
    )
    await db_session.commit()

    r = await client.get(
        "/api/v1/ansible/inventory?host=h9",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["ansible_host"] == "10.1.0.9"
    assert "_meta" not in body  # --host returns just the vars


# ── #6680: hosts only, and every one of them ────────────────────────────────


async def _site(
    client: AsyncClient,
    headers: dict[str, str],
    name: str,
    *hosts: tuple[str, str],
    cidr: str = "10.231.77.0/29",
) -> list[str]:
    """An IP space with one subnet and these hosts, made over the API, so the
    rows are the ones IPAM makes. Returns the hosts' ids."""

    async def made(path: str, body: dict[str, Any]) -> str:
        r = await client.post(f"/api/v1/ipam/{path}", json=body, headers=headers)
        assert r.status_code == 201, r.text
        return str(r.json()["id"])

    space = await made("spaces", {"name": name})
    block = await made("blocks", {"space_id": space, "network": cidr, "name": name})
    subnet = await made(
        "subnets", {"space_id": space, "block_id": block, "network": cidr, "name": name}
    )
    return [
        await made(
            f"subnets/{subnet}/addresses",
            {"address": address, "status": "allocated", "hostname": hostname},
        )
        for address, hostname in hosts
    ]


async def _nameless(db: AsyncSession, *ids: str) -> None:
    """As an address that was found on the wire: it has no hostname."""
    for address_id in ids:
        await db.execute(
            update(IPAddress)
            .where(IPAddress.id == uuid.UUID(address_id))
            .values(hostname=None, status="discovered")
        )


async def _aged(db: AsyncSession, *ids: str) -> None:
    """A day between the addresses, the first one the oldest."""
    start = datetime(2026, 1, 1, tzinfo=UTC)
    for n, address_id in enumerate(ids):
        await db.execute(
            update(IPAddress)
            .where(IPAddress.id == uuid.UUID(address_id))
            .values(created_at=start + timedelta(days=n))
        )
    await db.commit()


async def _inventory(client: AsyncClient, headers: dict[str, str], query: str = "") -> Any:
    r = await client.get(f"/api/v1/ansible/inventory{query}", headers=headers)
    assert r.status_code == 200, r.text
    return r.json()


def _named(inv: dict[str, Any]) -> dict[str, tuple[str, str]]:
    """Each host's address and space, by its name."""
    return {
        name: (v["ansible_host"], v["spatium_space"])
        for name, v in inv["_meta"]["hostvars"].items()
    }


async def _headers(db: AsyncSession) -> dict[str, str]:
    return {"Authorization": f"Bearer {await _admin_token(db)}"}


@pytest.mark.parametrize(
    ("cidr", "host", "rows"),
    [
        ("10.231.77.0/29", "10.231.77.3", {"10.231.77.0", "10.231.77.7"}),
        ("2001:db8:77::/64", "2001:db8:77::3", {"2001:db8:77::"}),
    ],
)
async def test_the_rows_ipam_makes_for_a_subnet_are_no_hosts(
    client: AsyncClient, db_session: AsyncSession, cidr: str, host: str, rows: set[str]
) -> None:
    h = await _headers(db_session)
    await _site(client, h, "Site", (host, "till"), cidr=cidr)
    made = set((await db_session.execute(select(IPAddress.address))).scalars())
    assert rows <= {str(a) for a in made}
    inv = await _inventory(client, h)
    listed = {address for address, _ in _named(inv).values()}
    assert host in listed and not rows & listed
    assert not {n for g in inv.values() for n in g.get("hosts", [])} - set(_named(inv))
    for status in ("network", "broadcast"):
        assert (await _inventory(client, h, f"?status={status}"))["all"]["hosts"] == []


async def test_sites_with_one_addressing_plan_are_hosts_of_their_own(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _headers(db_session)
    sites = ["Store 1", "Store 2", "Store 3", "Filiale Köln (neu)"]
    ids = [
        (await _site(client, h, s, ("10.231.77.3", "till"), ("10.231.77.4", "x"))) for s in sites
    ]
    await _nameless(db_session, *(second for _, second in ids))
    await _aged(db_session, *(i for pair in ids for i in pair))
    inv = await _inventory(client, h)
    names = {k: v for k, v in _named(inv).items() if v[0] in ("10.231.77.3", "10.231.77.4")}
    assert names == {
        "till": ("10.231.77.3", "Store 1"),
        "10.231.77.3": ("10.231.77.3", "Store 2"),
        "10.231.77.3_Store_3": ("10.231.77.3", "Store 3"),
        "10.231.77.3_Filiale_Köln_neu": ("10.231.77.3", "Filiale Köln (neu)"),
        "10.231.77.4": ("10.231.77.4", "Store 1"),
        "10.231.77.4_Store_2": ("10.231.77.4", "Store 2"),
        "10.231.77.4_Store_3": ("10.231.77.4", "Store 3"),
        "10.231.77.4_Filiale_Köln_neu": ("10.231.77.4", "Filiale Köln (neu)"),
    }
    assert sorted(inv["all"]["hosts"]) == sorted(_named(inv))
    # Each space's group holds its own hosts, and --host finds each by its name.
    for site in sites[:3]:
        group = inv[f"space_{site.replace(' ', '_')}"]["hosts"]
        assert {_named(inv)[n][1] for n in group} == {site}
    third = await _inventory(client, h, "?host=10.231.77.3_Store_3")
    assert third["spatium_space"] == "Store 3"


async def test_an_ipv6_address_and_its_space_are_one_name_for_limit(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """``--limit`` ends a name at a colon, except in a whole IPv6 address."""
    h = await _headers(db_session)
    host = "2001:db8:77::3"
    ids = [(await _site(client, h, s, (host, "x"), cidr="2001:db8:77::/64"))[0] for s in ("A", "B")]
    await _nameless(db_session, *ids)
    await _aged(db_session, *ids)
    names = {k: v for k, v in _named(await _inventory(client, h)).items() if v[0] == host}
    assert names == {host: (host, "A"), "2001-db8-77--3_B": (host, "B")}


async def test_a_name_stays_with_its_address(client: AsyncClient, db_session: AsyncSession) -> None:
    """The order of the rows in the table says nothing: an edit writes a row anew."""
    h = await _headers(db_session)
    ids = [(await _site(client, h, f"S{n}", ("10.231.77.3", "till")))[0] for n in range(4)]
    await _aged(db_session, ids[2], ids[0], ids[3], ids[1])
    expected = {
        "till": ("10.231.77.3", "S2"),
        "10.231.77.3": ("10.231.77.3", "S0"),
        "10.231.77.3_S3": ("10.231.77.3", "S3"),
        "10.231.77.3_S1": ("10.231.77.3", "S1"),
    }
    for edited in (None, *ids, ids[0]):
        if edited:
            r = await client.put(
                f"/api/v1/ipam/addresses/{edited}", json={"description": "x"}, headers=h
            )
            assert r.status_code == 200, r.text
        names = _named(await _inventory(client, h))
        assert {k: v for k, v in names.items() if v[0] == "10.231.77.3"} == expected


async def test_hosts_of_one_import_are_in_a_fixed_order_too(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """Rows written in one go were all created at the same time."""
    h = await _headers(db_session)
    low, *same = [
        (await _site(client, h, f"S{n}", (address, "till")))[0]
        for n, address in enumerate(["10.231.77.2"] + ["10.231.77.3"] * 3)
    ]
    order = [low, *sorted(same)]
    for address_id in reversed(order):
        row = update(IPAddress).where(IPAddress.id == uuid.UUID(address_id))
        await db_session.execute(row.values(created_at=datetime(2026, 1, 1, tzinfo=UTC)))
    await db_session.commit()
    names = _named(await _inventory(client, h))
    space = {i: f"S{n}" for n, i in enumerate([low, *same])}
    assert names["till"] == ("10.231.77.2", "S0")
    assert names["10.231.77.3"] == ("10.231.77.3", space[order[1]])
    for address_id in order[2:]:
        assert f"10.231.77.3_{space[address_id]}" in names


async def test_a_new_host_takes_no_name_away(client: AsyncClient, db_session: AsyncSession) -> None:
    h = await _headers(db_session)
    ids = [(await _site(client, h, f"S{n}", ("10.231.77.3", "till")))[0] for n in range(3)]
    await _aged(db_session, *ids)
    before = _named(await _inventory(client, h))
    await _site(client, h, "A", ("10.231.77.2", "till"), ("10.231.77.3", "till"))
    after = _named(await _inventory(client, h))
    assert before.items() <= after.items()
    assert after["10.231.77.3_A"] == ("10.231.77.3", "A")
    assert after["10.231.77.2"] == ("10.231.77.2", "A")


@pytest.mark.parametrize("given_up", ["delete", "orphan", "deprecated", "available"])
async def test_a_host_that_moved_keeps_its_name(
    client: AsyncClient, db_session: AsyncSession, given_up: str
) -> None:
    """The new address is added and the old one given up. IPAM keeps the old
    row with its hostname, but a play for the host is not for that address."""
    h = await _headers(db_session)
    old, new = [(await _site(client, h, s, ("10.231.77.3", "web1")))[0] for s in ("Old", "New")]
    await _aged(db_session, old, new)
    names = _named(await _inventory(client, h))
    assert names["web1"][1] == "Old"

    if given_up == "delete":
        r = await client.delete(f"/api/v1/ipam/addresses/{old}", headers=h)
    else:
        r = await client.put(f"/api/v1/ipam/addresses/{old}", json={"status": given_up}, headers=h)
    assert r.status_code in (200, 204), r.text
    names = _named(await _inventory(client, h))
    assert {k: v[1] for k, v in names.items() if v[0] == "10.231.77.3"} == {
        "web1": "New",
        "10.231.77.3": "Old",
    }

    # And so when it is the address that both are called by.
    await db_session.execute(update(IPAddress).values(hostname=None))
    await db_session.commit()
    names = _named(await _inventory(client, h))
    assert {k: v[1] for k, v in names.items() if v[0] == "10.231.77.3"} == {
        "10.231.77.3": "New",
        "10.231.77.3_Old": "Old",
    }


async def test_spaces_whose_names_read_the_same_keep_every_host(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _headers(db_session)
    ids = [
        (await _site(client, h, name, ("10.231.77.3", "x")))[0]
        for name in ("Site", "Site (1)", "Site 1", "***")
    ]
    await _nameless(db_session, *ids)
    await _aged(db_session, *ids)
    names = {k: v for k, v in _named(await _inventory(client, h)).items() if v[0] == "10.231.77.3"}
    assert names == {
        "10.231.77.3": ("10.231.77.3", "Site"),
        "10.231.77.3_Site_1": ("10.231.77.3", "Site (1)"),
        f"10.231.77.3_Site_1_{ids[2]}": ("10.231.77.3", "Site 1"),
        f"10.231.77.3_{ids[3]}": ("10.231.77.3", "***"),
    }
