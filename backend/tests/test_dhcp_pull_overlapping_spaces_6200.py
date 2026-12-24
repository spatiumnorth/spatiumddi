"""#6200 — the same network in two IP spaces.

The sync took the first subnet whose network matched, over all spaces, so it
could put a second copy of a Windows scope (and its reservations and leases)
on another space's subnet, and the importer could do the same with no space
picked. The group's own subnet is used; when it cannot be told, nothing is
written and the result says so.
"""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dhcp import DHCPScope, DHCPServer, DHCPServerGroup, DHCPStaticAssignment
from app.models.ipam import IPAddress, IPBlock, IPSpace, Subnet
from app.services.dhcp import pull_leases as pl
from app.services.dhcp_import.canonical import (
    ImportedReservation,
    ImportedScope,
    ImportPreview,
)
from app.services.dhcp_import.commit import _AmbiguousSubnet, _find_subnet, describe_mirrors

CIDR = "10.73.0.0/24"


class _Windows:
    async def get_scopes(self, _server: Any) -> list[dict[str, Any]]:
        return [
            {
                "scope_id": "10.73.0.0",
                "subnet_cidr": CIDR,
                "name": "office",
                "is_active": True,
                "lease_time": 3600,
                "options": {},
                "pools": [],
                "statics": [
                    {
                        "ip_address": "10.73.0.50",
                        "mac_address": "aa:bb:cc:00:73:50",
                        "hostname": "p",
                    }
                ],
            }
        ]

    async def get_leases(self, _server: Any) -> list[dict[str, Any]]:
        return [
            {"ip_address": "10.73.0.11", "mac_address": "aa:bb:cc:00:73:11", "hostname": "h"},
        ]


@pytest.fixture(autouse=True)
def _driver(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pl, "get_driver", lambda _d: _Windows())
    monkeypatch.setattr(pl, "is_agentless", lambda _d: True)


async def _group(db: AsyncSession, name: str) -> DHCPServerGroup:
    group = DHCPServerGroup(name=f"{name}-{uuid.uuid4().hex[:6]}", description="")
    db.add(group)
    await db.flush()
    return group


async def _subnet(db: AsyncSession, space_name: str) -> Subnet:
    space = IPSpace(name=space_name, description="")
    db.add(space)
    await db.flush()
    block = IPBlock(space_id=space.id, network="10.73.0.0/16", name="b")
    db.add(block)
    await db.flush()
    subnet = Subnet(space_id=space.id, block_id=block.id, network=CIDR, name=space_name)
    db.add(subnet)
    await db.flush()
    return subnet


async def _server(db: AsyncSession, group: DHCPServerGroup) -> DHCPServer:
    server = DHCPServer(
        name=f"w-{uuid.uuid4().hex[:6]}",
        driver="windows_dhcp",
        host="dhcp.example.test",
        port=67,
        server_group_id=group.id,
    )
    db.add(server)
    await db.commit()
    return server


async def _assign(db: AsyncSession, subnet_id: uuid.UUID, group_id: uuid.UUID) -> None:
    await db.execute(
        update(Subnet)
        .where(Subnet.id == subnet_id)
        .values(dhcp_inherit_settings=False, dhcp_server_group_id=group_id)
    )
    await db.commit()


async def _sync(db: AsyncSession, server: DHCPServer) -> pl.PullLeasesResult:
    await db.refresh(server)
    result = await pl.pull_leases_from_server(db, server, apply=True)
    await db.commit()
    assert result.errors == []
    return result


async def _written(db: AsyncSession) -> tuple[set[uuid.UUID], set[uuid.UUID]]:
    """Subnets that carry a scope, and subnets that carry an address row."""
    db.expire_all()
    scopes = set((await db.execute(select(DHCPScope.subnet_id))).scalars().all())
    addresses = set((await db.execute(select(IPAddress.subnet_id))).scalars().all())
    return scopes, addresses


@pytest.mark.asyncio
async def test_the_scope_stays_where_it_is(db_session: AsyncSession) -> None:
    group = await _group(db_session, "win")
    kea = await _group(db_session, "kea")
    # The other space's subnet is made first, so an unordered read returns it
    # first, as it came to after an edit of either row.
    other = (await _subnet(db_session, "space-b")).id
    mine = (await _subnet(db_session, "space-a")).id
    server = await _server(db_session, group)
    group_id, kea_id = group.id, kea.id
    await _assign(db_session, other, kea_id)
    db_session.add(DHCPScope(group_id=group_id, subnet_id=mine, name="old"))
    await db_session.commit()

    result = await _sync(db_session, server)

    assert result.warnings == []
    assert await _written(db_session) == ({mine}, {mine})


@pytest.mark.asyncio
@pytest.mark.parametrize("assigned", [0, 1])
async def test_a_first_sync_takes_the_subnet_assigned_to_the_group(
    db_session: AsyncSession, assigned: int
) -> None:
    group = await _group(db_session, "win")
    subnets = [(await _subnet(db_session, n)).id for n in ("space-a", "space-b")]
    server = await _server(db_session, group)
    await _assign(db_session, subnets[assigned], group.id)
    await db_session.refresh(server)

    result = await _sync(db_session, server)

    assert result.warnings == []
    assert await _written(db_session) == ({subnets[assigned]}, {subnets[assigned]})


@pytest.mark.asyncio
async def test_ambiguity_writes_nothing_and_says_so(db_session: AsyncSession) -> None:
    group = await _group(db_session, "win")
    await _subnet(db_session, "space-a")
    await _subnet(db_session, "space-b")
    server = await _server(db_session, group)

    result = await _sync(db_session, server)

    assert await _written(db_session) == (set(), set())
    assert len(result.warnings) == 1
    assert "space-a, space-b" in result.warnings[0]
    assert result.scopes_skipped_no_subnet == 0


@pytest.mark.asyncio
async def test_an_existing_duplicate_is_left_and_named(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def _no_leases(_self: Any, _server: Any) -> list[dict[str, Any]]:
        return []

    monkeypatch.setattr(_Windows, "get_leases", _no_leases)
    group = await _group(db_session, "win")
    subnets = [(await _subnet(db_session, n)).id for n in ("space-a", "space-b")]
    server = await _server(db_session, group)
    group_id = group.id
    for subnet_id in subnets:  # what the sync used to leave behind
        db_session.add(DHCPScope(group_id=group_id, subnet_id=subnet_id, name="old"))
    await db_session.commit()

    result = await _sync(db_session, server)

    names = (await db_session.execute(select(DHCPScope.name))).scalars().all()
    assert sorted(names) == ["old", "old"]
    assert (await db_session.execute(select(func.count(DHCPStaticAssignment.id)))).scalar() == 0
    assert len(result.warnings) == 1

    await _assign(db_session, subnets[0], group_id)
    result = await _sync(db_session, server)

    db_session.expire_all()
    scopes = (await db_session.execute(select(DHCPScope))).unique().scalars().all()
    assert {s.subnet_id: s.name for s in scopes} == {subnets[0]: "office", subnets[1]: "old"}
    assert len(result.warnings) == 1 and "space-b" in result.warnings[0]


@pytest.mark.asyncio
async def test_the_importer_takes_the_groups_subnet_or_refuses(
    db_session: AsyncSession,
) -> None:
    group = await _group(db_session, "win")
    await _subnet(db_session, "space-a")
    theirs = (await _subnet(db_session, "space-b")).id
    group_id = group.id
    await db_session.commit()

    with pytest.raises(_AmbiguousSubnet):
        await _find_subnet(db_session, CIDR, None, group_id)

    await _assign(db_session, theirs, group_id)
    found = await _find_subnet(db_session, CIDR, None, group_id)
    assert found is not None and found.id == theirs


@pytest.mark.asyncio
async def test_the_import_preview_says_the_scope_will_be_refused(
    db_session: AsyncSession,
) -> None:
    group = await _group(db_session, "win")
    await _subnet(db_session, "space-a")
    await _subnet(db_session, "space-b")
    host = ImportedReservation("10.73.0.50", "aa:bb:cc:00:73:50", hostname="p")
    scope = ImportedScope(subnet_cidr=CIDR, address_family="ipv4", reservations=[host])

    out = await describe_mirrors(
        db_session,
        ImportPreview(
            source="windows_dhcp",
            scopes=[scope],
            client_classes=[],
            conflicts=[],
            warnings=[],
            unsupported=[],
            total_pools=0,
            total_reservations=1,
            address_family_histogram={"ipv4": 1},
        ),
        target_group_id=group.id,
        ipam_space_id=None,
    )

    assert len(out) == 1 and "Pick an IP space" in out[0]
