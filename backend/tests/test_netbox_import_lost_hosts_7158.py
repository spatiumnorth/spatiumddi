"""The NetBox preview names the hosts that no subnet will hold (#7158).

A prefix with a smaller prefix inside it becomes a block, and a block holds no
addresses. The hosts of an office /24 with one /32 in it were counted by the
preview and refused one by one at the commit. Nothing had said so before.

Runs against ``_netbox_server`` through the importer's own client.
"""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.auth import User
from app.models.ipam import IPAddress, IPBlock, IPSpace
from app.services.ai.operations import get_operation
from app.services.netbox_import.canonical import ImportPreview
from app.services.netbox_import.commit import CommitResult, commit_import
from app.services.netbox_import.preview import preview_netbox_import
from tests._netbox_server import TOKEN, URL, NetBoxServer
from tests._tenancy_helpers import bearer

WHY = (
    "Some addresses are not imported, because no subnet would hold them. A prefix with smaller "
    "ones inside it becomes a block, and a block holds no addresses. To import them too, make a "
    "subnet for them here, or a prefix in NetBox, and import again."
)
WHY_NO_PREFIX = (
    "Some addresses are not imported, because no subnet would hold them. To import them too, "
    "make a subnet for them here, or a prefix in NetBox, and import again."
)


@pytest.fixture
def nb(monkeypatch: pytest.MonkeyPatch) -> NetBoxServer:
    return NetBoxServer().install(monkeypatch)


@pytest.fixture
async def admin(db_session: AsyncSession) -> User:
    user = User(
        username="import-admin",
        email="import-admin@example.com",
        display_name="import-admin",
        hashed_password="x",
        is_superadmin=True,
    )
    db_session.add(user)
    await db_session.commit()
    return user


@pytest.fixture
async def target(db_session: AsyncSession) -> uuid.UUID:
    space = IPSpace(name="target")
    db_session.add(space)
    await db_session.commit()
    return space.id


async def _preview(db: AsyncSession, target: uuid.UUID | None = None, **kw: Any) -> ImportPreview:
    how = {"space_strategy": "single", "target_space_id": target} if target else {}
    return await preview_netbox_import(db, base_url=URL, token=TOKEN, **how, **kw)


async def _commit(
    db: AsyncSession, admin: User, plan: ImportPreview, target: uuid.UUID | None = None
) -> CommitResult:
    """Commit, where every row of the plan has to go through."""
    how: dict[str, Any] = {"space_strategy": "single", "target_space_id": target} if target else {}
    done = await commit_import(db, preview=plan, conflict_actions={}, actor=admin, **how)
    assert done.total_failed == 0, [(e.key, e.error) for e in done.entities if e.error]
    return done


async def _stored(db: AsyncSession) -> list[str]:
    return sorted(str(a) for a in (await db.execute(select(IPAddress.address))).scalars())


def _office(nb: NetBoxServer, *, vrf: Any = None) -> None:
    """An office LAN with hosts of its own and one /32 inside, and a LAN without."""
    nb.prefix("10.234.1.0/24", vrf=vrf)
    nb.prefix("10.234.1.200/32", vrf=vrf)
    nb.prefix("10.234.2.0/24", vrf=vrf)
    for address in ("10.234.1.10/24", "10.234.1.11/24", "10.234.1.200/32", "10.234.2.10/24"):
        nb.address(address, vrf=vrf)


@pytest.mark.asyncio
async def test_hosts_of_a_prefix_with_a_smaller_one_inside_are_named(
    db_session: AsyncSession, admin: User, nb: NetBoxServer, target: uuid.UUID
) -> None:
    _office(nb)
    nb.ip_range("10.234.2.50/24", "10.234.2.60/24")

    plan = await _preview(db_session, target)

    assert plan.warnings[:2] == [
        WHY,
        "2 address(es) of prefix 10.234.1.0/24 fall in none of the smaller prefixes inside it; "
        "they are not imported.",
    ]
    # The plan has what will arrive, so its counts are right, and all of it does.
    assert [a.address for a in plan.addresses] == ["10.234.1.200", "10.234.2.10"]
    done = await _commit(db_session, admin, plan, target)
    assert await _stored(db_session) == ["10.234.1.200", "10.234.2.10"]
    assert done.warnings[:2] == plan.warnings[:2]


@pytest.mark.asyncio
async def test_nothing_is_said_when_every_host_has_a_subnet(
    db_session: AsyncSession, admin: User, nb: NetBoxServer
) -> None:
    nb.aggregate("10.0.0.0/8")
    nb.prefix("10.234.0.0/16", status="container")
    for cidr, address in (
        ("10.234.2.0/24", "10.234.2.10/24"),
        ("10.234.3.4/31", "10.234.3.5/31"),
        ("2001:db8::/64", "2001:db8::10/64"),
        # A multicast subnet has a warning of its own, and the commit skips its hosts.
        ("239.1.1.0/24", "239.1.1.5/24"),
    ):
        nb.prefix(cidr)
        nb.address(address)

    plan = await _preview(db_session)

    assert plan.warnings == [
        "Subnet 239.1.1.0/24 is multicast; addresses inside it will be skipped "
        "(create a multicast group post-import instead)."
    ]
    assert len(plan.addresses) == 4
    await _commit(db_session, admin, plan)
    assert await _stored(db_session) == ["10.234.2.10", "10.234.3.5", "2001:db8::10"]


@pytest.mark.asyncio
async def test_one_line_for_a_prefix_and_not_for_a_host(
    db_session: AsyncSession, nb: NetBoxServer
) -> None:
    """Each host counts for the smallest prefix that is around it, in its own VRF."""
    vrf = nb.vrf("cust-a", "65010:1")
    nb.aggregate("10.0.0.0/8")
    for table in (None, vrf):
        nb.prefix("10.234.0.0/16", vrf=table, status="container")
        nb.prefix("10.234.1.0/24", vrf=table)
        nb.prefix("10.234.1.200/32", vrf=table)
        for last in range(1, 151 if table is None else 3):
            nb.address(f"10.234.1.{last}/24", vrf=table)
    nb.address("10.234.99.1/16")
    nb.prefix("2001:db8::/48")
    nb.prefix("2001:db8::/64")
    nb.address("2001:db8:0:1::5/48")

    plan = await _preview(db_session)

    assert plan.addresses == []
    end = "fall in none of the smaller prefixes inside it; they are not imported."
    assert sorted(plan.warnings[1:]) == [
        f"1 address(es) of prefix 10.234.0.0/16 in IP space 'Global' {end}",
        f"1 address(es) of prefix 2001:db8::/48 in IP space 'Global' {end}",
        f"150 address(es) of prefix 10.234.1.0/24 in IP space 'Global' {end}",
        f"2 address(es) of prefix 10.234.1.0/24 in IP space 'cust-a' {end}",
    ]


@pytest.mark.asyncio
async def test_addresses_that_no_prefix_holds_are_named_too(
    db_session: AsyncSession, admin: User, nb: NetBoxServer, target: uuid.UUID
) -> None:
    """An aggregate is not a prefix, and a prefix of another VRF is not one of theirs."""
    vrf = nb.vrf("cust-a", "65010:1")
    nb.aggregate("192.0.2.0/24")
    nb.prefix("10.50.0.0/24")
    nb.prefix("10.234.2.0/24", vrf=vrf)
    nb.address("10.234.2.10/24")
    for last in range(1, 8):
        nb.address(f"192.0.2.{last}/32")
    nb.address("10.99.0.1/24", vrf=vrf)

    plan = await _preview(db_session)
    assert plan.warnings == [
        WHY_NO_PREFIX,
        "8 address(es) for IP space 'Global' are in no imported prefix; they are not imported: "
        "10.234.2.10, 192.0.2.1, 192.0.2.2, 192.0.2.3, 192.0.2.4 and 3 more.",
        "1 address(es) for IP space 'cust-a' are in no imported prefix; they are not imported: "
        "10.99.0.1.",
    ]
    assert plan.addresses == []
    await _commit(db_session, admin, plan)

    # In one target space the subnet of the VRF holds the address that is in none.
    plan = await _preview(db_session, target)
    assert plan.warnings == [
        WHY_NO_PREFIX,
        "8 address(es) are in no imported prefix; they are not imported: "
        "192.0.2.1, 192.0.2.2, 192.0.2.3, 192.0.2.4, 192.0.2.5 and 3 more.",
    ]
    await _commit(db_session, admin, plan, target)
    assert await _stored(db_session) == ["10.234.2.10"]


@pytest.mark.asyncio
@pytest.mark.parametrize("single", [True, False])
async def test_a_subnet_that_is_here_already_holds_them(
    db_session: AsyncSession,
    client: AsyncClient,
    admin: User,
    nb: NetBoxServer,
    target: uuid.UUID,
    single: bool,
) -> None:
    """What the preview tells a person to do works: a subnet in that block, then again."""
    _office(nb)
    into = target if single else None
    await _commit(db_session, admin, await _preview(db_session, into), into)
    block = (
        await db_session.execute(select(IPBlock).where(IPBlock.network == "10.234.1.0/24"))
    ).scalar_one()
    made = await client.post(
        "/api/v1/ipam/subnets",
        json={
            "space_id": str(block.space_id),
            "block_id": str(block.id),
            "network": "10.234.1.0/25",
            "name": "Office",
        },
        headers=bearer(admin),
    )
    assert made.status_code == 201, made.text

    plan = await _preview(db_session, into)

    assert plan.warnings == []
    await _commit(db_session, admin, plan, into)
    assert {"10.234.1.10", "10.234.1.11"} <= set(await _stored(db_session))


@pytest.mark.asyncio
async def test_a_prefix_for_them_in_netbox_holds_them(
    db_session: AsyncSession, admin: User, nb: NetBoxServer, target: uuid.UUID
) -> None:
    _office(nb)
    nb.prefix("10.234.1.0/28")
    plan = await _preview(db_session, target)
    assert plan.warnings == []
    await _commit(db_session, admin, plan, target)
    assert await _stored(db_session) == [
        "10.234.1.10",
        "10.234.1.11",
        "10.234.1.200",
        "10.234.2.10",
    ]


@pytest.mark.asyncio
async def test_a_filter_that_leaves_the_prefix_out_says_so(
    db_session: AsyncSession, nb: NetBoxServer, target: uuid.UUID
) -> None:
    """Active hosts of a reserved prefix, with the status filter on active."""
    nb.prefix("10.234.5.0/24", status="reserved")
    nb.address("10.234.5.1/24")
    plan = await _preview(db_session, target, filters={"status": "active"})
    assert plan.warnings == [
        f"{WHY_NO_PREFIX} If a filter held their prefix back, import without it.",
        "1 address(es) are in no imported prefix; they are not imported: 10.234.5.1.",
    ]


@pytest.mark.asyncio
async def test_a_subnet_in_the_trash_or_in_another_space_holds_nothing(
    db_session: AsyncSession, client: AsyncClient, admin: User, nb: NetBoxServer
) -> None:
    _office(nb)
    headers = bearer(admin)

    async def made(kind: str, **body: Any) -> str:
        answer = await client.post(f"/api/v1/ipam/{kind}", json=body, headers=headers)
        assert answer.status_code == 201, answer.text
        return str(answer.json()["id"])

    subnets, spaces = [], []
    for name in ("trashed", "live"):
        spaces.append(await made("spaces", name=name))
        block = await made("blocks", space_id=spaces[-1], network="10.234.1.0/24", name="b")
        subnets.append(
            await made("subnets", space_id=spaces[-1], block_id=block, network="10.234.1.0/25")
        )
    gone = await client.delete(f"/api/v1/ipam/subnets/{subnets[0]}", headers=headers)
    assert gone.status_code == 204, gone.text

    said = [(await _preview(db_session, uuid.UUID(space))).warnings for space in spaces]

    assert said[0][1].startswith("2 address(es) of prefix 10.234.1.0/24 fall")
    assert said[1] == []


@pytest.mark.asyncio
async def test_the_copilots_card_and_result_name_them(
    db_session: AsyncSession, admin: User, nb: NetBoxServer
) -> None:
    """Its result had them among the failed rows, and they are not in the plan now."""
    _office(nb)
    op = get_operation("commit_netbox_import")
    assert op is not None
    args = op.args_model(base_url=URL, token=TOKEN)

    card = (await op.preview(db_session, admin, args)).preview_text or ""
    done = await op.apply(db_session, admin, args)

    lost = "2 address(es) of prefix 10.234.1.0/24 in IP space 'Global' fall in none of"
    assert lost in card
    assert (done["addresses_created"], done["total_failed"]) == (2, 0)
    assert done["warnings"][1].startswith(lost)


@pytest.mark.asyncio
async def test_the_copilot_says_why_there_is_nothing_to_import(
    db_session: AsyncSession, admin: User, nb: NetBoxServer
) -> None:
    """There is something in this NetBox, and no subnet for it."""
    nb.address("10.234.2.10/24")
    op = get_operation("commit_netbox_import")
    assert op is not None
    args = op.args_model(base_url=URL, token=TOKEN)

    card = await op.preview(db_session, admin, args)

    assert (card.ok, card.detail.split("\n")) == (
        False,
        [
            "No IPAM rows found to import from NetBox",
            WHY_NO_PREFIX,
            "1 address(es) for IP space 'Global' are in no imported prefix; "
            "they are not imported: 10.234.2.10.",
        ],
    )
    with pytest.raises(ValueError) as refusal:
        await op.apply(db_session, admin, args)
    assert str(refusal.value) == card.detail
