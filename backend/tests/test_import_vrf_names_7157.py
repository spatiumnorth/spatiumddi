"""Each VRF of an import keeps its own networks and hosts (#7157).

NetBox and phpIPAM tell VRFs apart by id. Two may have one name: every tenant
may have its own MGMT. SpatiumDDI tells VRFs and IP spaces apart by name, and
the importer did too, so the second MGMT was taken for the first one: its
hosts were stored in the first one's subnet. A VRF called Global took the
networks that are in no VRF.

The NetBox half runs against ``_netbox_server`` through the importer's own
client, from the preview to the rows in the database.
"""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import delete, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.auth import User
from app.models.ipam import IPAddress, IPSpace, Subnet
from app.models.ownership import Customer
from app.models.tenant import Tenant
from app.models.vrf import VRF
from app.services.ai.operations import get_operation
from app.services.netbox_import import commit as importer
from app.services.netbox_import.canonical import (
    ConflictAction,
    ImportedAddress,
    ImportedCustomer,
    ImportedSpace,
    ImportedSubnet,
    ImportedVRF,
    ImportPreview,
)
from app.services.netbox_import.commit import CommitResult, commit_import
from app.services.netbox_import.names import VRFNames, VRFRow
from app.services.netbox_import.preview import preview_netbox_import
from app.services.phpipam_import import preview as ipam_preview
from app.services.phpipam_import.preview import preview_phpipam_import
from tests._netbox_server import TOKEN, URL, NetBoxServer
from tests._tenancy_helpers import bearer
from tests.conftest import _TestSessionLocal

ACME, UMBRELLA = "65010:1", "65010:2"
LAN = "10.232.0.0/24"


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


async def _preview(db: AsyncSession, **kw: Any) -> ImportPreview:
    return await preview_netbox_import(db, base_url=URL, token=TOKEN, **kw)


async def _commit(
    db: AsyncSession,
    admin: User,
    plan: ImportPreview,
    space_strategy: str = "per_vrf",
    action: ConflictAction = "skip",
    **kw: Any,
) -> CommitResult:
    actions = {c.key: action for c in plan.conflicts}
    done = await commit_import(
        db, preview=plan, conflict_actions=actions, space_strategy=space_strategy, actor=admin, **kw
    )
    assert done.total_failed == 0, [(e.kind, e.key, e.error) for e in done.entities if e.error]
    return done


async def _import(db: AsyncSession, admin: User, **kw: Any) -> ImportPreview:
    plan = await _preview(db, **kw)
    kw.pop("filters", None)
    await _commit(db, admin, plan, **kw)
    return plan


async def _hosts(db: AsyncSession) -> dict[str, list[str]]:
    """IP space -> the names of the hosts in it."""
    rows = await db.execute(
        select(IPSpace.name, IPAddress.hostname)
        .join(Subnet, Subnet.space_id == IPSpace.id)
        .join(IPAddress, IPAddress.subnet_id == Subnet.id)
        .where(IPAddress.hostname.is_not(None))
        .order_by(IPSpace.name, IPAddress.hostname)
    )
    out: dict[str, list[str]] = {}
    for space, host in rows:
        out.setdefault(space, []).append(host)
    return out


async def _links(db: AsyncSession) -> dict[str, str | None]:
    """IP space -> the VRF it is linked to, as "name RD"."""
    rows = await db.execute(
        select(IPSpace.name, VRF.name, VRF.route_distinguisher).outerjoin(
            VRF, VRF.id == IPSpace.vrf_id
        )
    )
    return {space: name and f"{name} {rd or '-'}" for space, name, rd in rows}


async def _vrfs(db: AsyncSession) -> dict[str, str | None]:
    return {n: rd for n, rd in await db.execute(select(VRF.name, VRF.route_distinguisher))}


def _two_customers(
    nb: NetBoxServer,
    name: str = "MGMT",
    rds: tuple[str | None, str | None] = (ACME, UMBRELLA),
    tenants: tuple[Any, Any] = (None, None),
) -> list[dict[str, Any]]:
    """Two customers' VRFs of one name, each with the same subnet and its own hosts."""
    vrfs = [nb.vrf(name, rd, tenant=t) for rd, t in zip(rds, tenants, strict=True)]
    for vrf, tenant, who, hosts in zip(
        vrfs, tenants, ("acme", "umbrella"), ((10, 11), (10, 12, 13)), strict=True
    ):
        nb.prefix(LAN, vrf=vrf, tenant=tenant)
        for last in hosts:
            nb.address(f"10.232.0.{last}/24", f"{who}{last}", vrf=vrf, tenant=tenant)
    return vrfs


ACME_HOSTS = ["acme10", "acme11"]
UMBRELLA_HOSTS = ["umbrella10", "umbrella12", "umbrella13"]


# ── Two VRFs of one name ───────────────────────────────────────────────── #


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("rds", "second"),
    [
        ((ACME, UMBRELLA), "MGMT (65010:2)"),
        # NetBox lists these two the other way round: the older VRF keeps the name.
        (("65010:9", UMBRELLA), "MGMT (65010:2)"),
        ((None, UMBRELLA), "MGMT (65010:2)"),
        ((ACME, None), "MGMT (NetBox id 502)"),
        ((None, None), "MGMT (NetBox id 502)"),
    ],
)
async def test_two_vrfs_of_one_name_keep_their_hosts_apart(
    db_session: AsyncSession,
    admin: User,
    nb: NetBoxServer,
    rds: tuple[str | None, str | None],
    second: str,
) -> None:
    _two_customers(nb, rds=rds)

    plan = await _import(db_session, admin)

    assert await _hosts(db_session) == {"MGMT": ACME_HOSTS, second: UMBRELLA_HOSTS}
    assert {s.name for s in plan.spaces} == {"MGMT", second, "Global"}
    assert await _links(db_session) == {
        "MGMT": f"MGMT {rds[0] or '-'}",
        second: f"{second} {rds[1] or '-'}",
        "Global": None,
    }

    # A second import finds both pairs again, and makes no third.
    again = await _commit(db_session, admin, await _preview(db_session))
    assert again.total_created == 0, [
        (e.kind, e.key) for e in again.entities if e.action_taken == "created"
    ]
    assert await _hosts(db_session) == {"MGMT": ACME_HOSTS, second: UMBRELLA_HOSTS}


@pytest.mark.asyncio
async def test_vrf_names_that_differ_in_case_are_two_names(
    db_session: AsyncSession, admin: User, nb: NetBoxServer
) -> None:
    for name in ("mgmt", "MGMT"):
        vrf = nb.vrf(name)
        nb.prefix(LAN, vrf=vrf)
        nb.address("10.232.0.10/24", f"in-{'lower' if name == 'mgmt' else 'upper'}", vrf=vrf)
    await _import(db_session, admin)
    assert await _hosts(db_session) == {"mgmt": ["in-lower"], "MGMT": ["in-upper"]}


@pytest.mark.asyncio
async def test_a_name_of_ours_that_is_taken_is_not_given_twice(
    db_session: AsyncSession, admin: User, nb: NetBoxServer
) -> None:
    """A third VRF really is called ``MGMT (65010:2)``."""
    third = nb.vrf(f"MGMT ({UMBRELLA})", "65010:3")
    nb.prefix(LAN, vrf=third)
    nb.address("10.232.0.10/24", "third10", vrf=third)
    _, umbrella = _two_customers(nb)

    await _import(db_session, admin)

    assert await _hosts(db_session) == {
        "MGMT": ACME_HOSTS,
        f"MGMT ({UMBRELLA})": ["third10"],
        f"MGMT (NetBox id {umbrella['id']})": UMBRELLA_HOSTS,
    }


def test_there_is_always_one_more_name() -> None:
    names = ["MGMT", f"MGMT ({ACME})", "MGMT (NetBox id 9)", "MGMT (2)"]
    here = [VRFRow(uuid.uuid4(), name, UMBRELLA, None) for name in names]
    vrf = ImportedVRF(name="MGMT", rd=ACME, netbox_id=9)
    assert [n.name for n in VRFNames([vrf], here, source="netbox").all] == ["MGMT (3)"]


@pytest.mark.asyncio
async def test_a_vrf_listed_twice_is_one_vrf(
    db_session: AsyncSession, admin: User, nb: NetBoxServer
) -> None:
    """NetBox pages by offset, so a row added meanwhile can show another one twice."""
    vrf = nb.vrf("cust-a", ACME)
    nb.rows["ipam/vrfs"].append(vrf)
    plan = await _import(db_session, admin)
    assert [v.name for v in plan.vrfs] == ["cust-a"]
    assert {s.name for s in plan.spaces} == {"cust-a", "Global"}


# ── A VRF with the name of the space for "no VRF" ──────────────────────── #


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("name", "rd", "space"),
    [
        ("Global", "65010:9", "Global (65010:9)"),
        ("Global", None, "Global (NetBox id 501)"),
        ("GLOBAL", "65010:9", "GLOBAL"),
    ],
)
async def test_a_vrf_called_global_is_not_the_global_table(
    db_session: AsyncSession,
    admin: User,
    nb: NetBoxServer,
    name: str,
    rd: str | None,
    space: str,
) -> None:
    core = nb.vrf(name, rd)
    nb.prefix(LAN)
    nb.address("10.232.0.10/24", "office")
    nb.prefix(LAN, vrf=core)
    nb.address("10.232.0.12/24", "core", vrf=core)
    nb.aggregate("10.0.0.0/8")

    plan = await _import(db_session, admin)

    assert await _hosts(db_session) == {"Global": ["office"], space: ["core"]}
    assert await _links(db_session) == {"Global": None, space: f"{name} {rd or '-'}"}
    assert any(repr(space) in w for w in plan.warnings) == (space != name)
    assert (await _commit(db_session, admin, await _preview(db_session))).total_created == 0


@pytest.mark.asyncio
async def test_a_global_space_that_was_linked_to_that_vrf_is_for_no_vrf_again(
    db_session: AsyncSession, admin: User, nb: NetBoxServer
) -> None:
    """An older import made one IP space of the two, with a link to the VRF."""
    ours = VRF(name="Global", route_distinguisher="65010:9")
    db_session.add(ours)
    await db_session.flush()
    db_session.add(IPSpace(name="Global", vrf_id=ours.id))
    await db_session.commit()
    for vrf, name in ((nb.vrf("Global", "65010:9"), "core"), (None, "office")):
        nb.prefix(LAN, vrf=vrf)
        nb.address("10.232.0.10/24", name, vrf=vrf)

    await _import(db_session, admin)

    assert await _hosts(db_session) == {"Global": ["office"], "Global (65010:9)": ["core"]}


@pytest.mark.asyncio
async def test_a_vrf_without_a_name_is_not_the_global_table_either(
    db_session: AsyncSession, admin: User, nb: NetBoxServer
) -> None:
    nameless = nb.vrf("")
    nb.prefix(LAN, vrf=nameless)
    nb.address("10.232.0.10/24", "nameless", vrf=nameless)

    plan = await _preview(db_session)
    done = await commit_import(db_session, preview=plan, conflict_actions={}, actor=admin)

    assert [e.error for e in done.entities if e.kind in ("subnet", "ip_address")] == [
        f"no target space resolved for {LAN}",
        "no target space resolved for 10.232.0.10",
    ]
    assert await _hosts(db_session) == {}


# ── What the preview says ──────────────────────────────────────────────── #


@pytest.mark.asyncio
async def test_the_preview_says_which_names_it_makes(
    db_session: AsyncSession, admin: User, nb: NetBoxServer
) -> None:
    _two_customers(nb)
    nb.vrf("lab", "65010:3")
    nb.ip_range("10.1.0.1/24", "10.1.0.9/24")
    space = IPSpace(name="target")
    db_session.add(space)
    await db_session.commit()

    plan = await _preview(db_session)
    assert plan.warnings[0] == (
        "NetBox has 2 VRFs called 'MGMT'. Each becomes a VRF and an IP space of its own: "
        "'MGMT' (RD 65010:1), 'MGMT (65010:2)'."
    )
    assert not [w for w in plan.warnings if "'lab'" in w]

    # One target space takes everything, as its operator chose; the VRFs stay two.
    plan = await _import(db_session, admin, space_strategy="single", target_space_id=space.id)
    assert plan.warnings[0] == (
        "NetBox has 2 VRFs called 'MGMT'. Each becomes a VRF of its own: "
        "'MGMT' (RD 65010:1), 'MGMT (65010:2)'."
    )
    assert await _vrfs(db_session) == {
        "MGMT": ACME,
        "MGMT (65010:2)": UMBRELLA,
        "lab": "65010:3",
    }


@pytest.mark.asyncio
async def test_hundreds_of_vrf_names_are_a_few_lines(
    db_session: AsyncSession, nb: NetBoxServer
) -> None:
    for n in range(300):
        nb.vrf("MGMT", f"65010:{n + 1}")
    plan = await _preview(db_session)
    assert len({s.name for s in plan.spaces}) == 301
    assert len(plan.warnings) == 1
    assert plan.warnings[0].startswith("NetBox has 300 VRFs called 'MGMT'.")
    assert plan.warnings[0].endswith(" and 295 more.")

    # Another install, where every name is one that is here already.
    db_session.add_all(VRF(name=f"v{n}", route_distinguisher=f"65099:{n}") for n in range(40))
    db_session.add_all(VRF(name=f"w{n}") for n in range(40))
    await db_session.commit()
    nb.rows = {}
    for n in range(40):
        nb.vrf(f"v{n}", f"65010:{n}")
        nb.vrf(f"w{n}", f"65011:{n}")
    said = (await _preview(db_session)).warnings
    assert len(said) == 7
    assert said[5] == "35 more VRF names are told apart in the same way."
    assert " and 35 more. If one of them " in said[6]


# ── The import takes one tenant at a time ──────────────────────────────── #


@pytest.mark.asyncio
@pytest.mark.parametrize("rds", [(ACME, UMBRELLA), (None, None)])
async def test_a_tenant_at_a_time_keeps_them_apart_too(
    db_session: AsyncSession, admin: User, nb: NetBoxServer, rds: tuple[str | None, str | None]
) -> None:
    tenants = nb.tenant("ACME"), nb.tenant("Umbrella")
    vrfs = _two_customers(nb, rds=rds, tenants=tenants)
    second = f"MGMT ({UMBRELLA})" if rds[1] else f"MGMT (NetBox id {vrfs[1]['id']})"
    apart = {"MGMT": ACME_HOSTS, second: UMBRELLA_HOSTS}

    await _import(db_session, admin, filters={"tenant_id": tenants[0]["id"]})
    plan = await _import(db_session, admin, filters={"tenant_id": tenants[1]["id"]})

    assert [v.name for v in plan.vrfs] == [second]
    who = f"RD {UMBRELLA}" if rds[1] else f"NetBox id {vrfs[1]['id']}"
    assert plan.warnings[0] == (
        f"VRF 'MGMT' ({who}) is imported as '{second}': "
        "SpatiumDDI has another VRF called 'MGMT'."
    )
    assert await _hosts(db_session) == apart

    # Then everything at once: all of it is there.
    done = await _commit(db_session, admin, await _preview(db_session))
    assert [e.key for e in done.entities if e.action_taken == "created"] == []
    assert await _hosts(db_session) == apart


@pytest.mark.asyncio
async def test_a_tenants_prefix_in_a_vrf_of_nobody_is_in_that_vrf(
    db_session: AsyncSession, admin: User, nb: NetBoxServer
) -> None:
    """The tenant filter holds for VRFs too. Such a prefix ended up in Global."""
    acme = nb.tenant("ACME")
    shared = nb.vrf("shared", "65010:7", import_targets=[{"name": "65010:700"}])
    hidden = nb.vrf("hidden", "65010:8")
    nb.vrf("of-nobody", "65010:9")
    for vrf, name in ((shared, "in-shared"), (hidden, "in-hidden"), (None, "in-none")):
        nb.prefix(LAN, vrf=vrf, tenant=acme)
        nb.address("10.232.0.10/24", name, vrf=vrf, tenant=acme)
    # The token may not see this one: only its prefixes name it.
    nb.rows["ipam/vrfs"].remove(hidden)

    plan = await _import(db_session, admin, filters={"tenant_id": acme["id"]})

    assert await _hosts(db_session) == {
        "shared": ["in-shared"],
        "hidden": ["in-hidden"],
        "Global": ["in-none"],
    }
    # The VRF's own row says more than its prefix does of it.
    assert [(v.name, v.rd, v.import_targets) for v in plan.vrfs] == [
        ("shared", "65010:7", ["65010:700"]),
        ("hidden", "65010:8", []),
    ]


# ── VRFs and IP spaces that are here already ───────────────────────────── #


@pytest.mark.asyncio
async def test_another_vrf_of_that_name_here_is_left_alone(
    db_session: AsyncSession, admin: User, nb: NetBoxServer
) -> None:
    """One made by hand, with an RD that says it is not the one in NetBox."""
    ours = VRF(name="MGMT", route_distinguisher="65099:1")
    db_session.add(ours)
    await db_session.flush()
    db_session.add(IPSpace(name="MGMT", vrf_id=ours.id))
    await db_session.commit()
    _two_customers(nb)

    await _import(db_session, admin)

    assert await _hosts(db_session) == {
        f"MGMT ({ACME})": ACME_HOSTS,
        f"MGMT ({UMBRELLA})": UMBRELLA_HOSTS,
    }
    assert (await _links(db_session))["MGMT"] == "MGMT 65099:1"


@pytest.mark.asyncio
@pytest.mark.parametrize("linked", [True, False])
async def test_a_vrf_here_without_an_rd_is_still_found_by_its_name(
    db_session: AsyncSession, admin: User, nb: NetBoxServer, linked: bool
) -> None:
    ours = VRF(name="cust-a")
    db_session.add(ours)
    await db_session.flush()
    db_session.add(IPSpace(name="cust-a", vrf_id=ours.id if linked else None))
    await db_session.commit()
    vrf = nb.vrf("cust-a", ACME)
    nb.prefix(LAN, vrf=vrf)
    nb.address("10.232.0.10/24", "a10", vrf=vrf)

    plan = await _import(db_session, admin)

    assert await _hosts(db_session) == {"cust-a": ["a10"]}
    assert await _vrfs(db_session) == {"cust-a": None}
    # Only the name says that the two are one, and the preview says so.
    assert plan.warnings == [
        "VRFs matched by name only, because they have no RD in SpatiumDDI: 'cust-a'. "
        "If one of them is another VRF than in NetBox, give it its RD first."
    ]


@pytest.mark.asyncio
@pytest.mark.parametrize("rd", [None, "65099:1"])
async def test_a_match_by_name_is_listed_too_when_netbox_has_no_rd(
    db_session: AsyncSession, admin: User, nb: NetBoxServer, rd: str | None
) -> None:
    """ACME's VRF was made by hand. Nothing says that Umbrella's in NetBox is another."""
    ours = VRF(name="MGMT", route_distinguisher=rd)
    db_session.add(ours)
    await db_session.flush()
    db_session.add(IPSpace(name="MGMT", vrf_id=ours.id))
    await db_session.commit()
    vrf = nb.vrf("MGMT")
    nb.prefix(LAN, vrf=vrf)
    nb.address("10.232.0.10/24", "umbrella10", vrf=vrf)

    assert (await _preview(db_session)).warnings == [
        "VRFs matched by name only, because they have no RD in NetBox: 'MGMT'. If one of them "
        "is another VRF than in NetBox, rename it and its IP space here first."
    ]

    # What it asks for works.
    for model in (VRF, IPSpace):
        await db_session.execute(update(model).where(model.name == "MGMT").values(name="ACME"))
    await db_session.commit()
    assert (await _import(db_session, admin)).warnings == []
    assert await _links(db_session) == {
        "ACME": f"ACME {rd or '-'}",
        "MGMT": "MGMT -",
        "Global": None,
    }
    assert await _hosts(db_session) == {"MGMT": ["umbrella10"]}

    # The next time its NetBox id says which one it is.
    assert (await _preview(db_session)).warnings == []


@pytest.mark.asyncio
async def test_a_vrf_made_by_hand_stays_the_firsts(
    db_session: AsyncSession, admin: User, nb: NetBoxServer
) -> None:
    """It has nothing but a name. The second one, alone, still finds its own."""
    db_session.add(VRF(name="MGMT"))
    await db_session.commit()
    tenants = nb.tenant("ACME"), nb.tenant("Umbrella")
    _two_customers(nb, rds=(None, None), tenants=tenants)
    await _import(db_session, admin)
    before = await _hosts(db_session)
    assert sorted(before.values()) == [ACME_HOSTS, UMBRELLA_HOSTS]

    plan = await _preview(db_session, filters={"tenant_id": tenants[1]["id"]})
    assert (await _commit(db_session, admin, plan)).total_created == 0
    assert await _hosts(db_session) == before


@pytest.mark.asyncio
async def test_an_rd_goes_before_a_name(
    db_session: AsyncSession, admin: User, nb: NetBoxServer
) -> None:
    """The VRF here has the name of one VRF in NetBox and the RD of the other."""
    db_session.add(VRF(name="cust-b", route_distinguisher=ACME))
    await db_session.commit()
    b = nb.vrf("cust-b")
    a = nb.vrf("cust-a", ACME)
    for vrf in (a, b):
        nb.prefix(LAN, vrf=vrf)
        nb.address("10.232.0.10/24", f"in-{vrf['name']}", vrf=vrf)

    await _import(db_session, admin)

    second = f"cust-b (NetBox id {b['id']})"
    assert await _hosts(db_session) == {"cust-a": ["in-cust-a"], second: ["in-cust-b"]}
    assert await _links(db_session) == {
        "cust-a": f"cust-b {ACME}",
        second: f"{second} -",
        "Global": None,
    }


@pytest.mark.asyncio
async def test_the_rd_of_a_vrf_made_by_hand_settles_whose_it_is(
    db_session: AsyncSession, admin: User, nb: NetBoxServer
) -> None:
    """What the preview tells a person to do about a match by name only."""
    db_session.add(VRF(name="MGMT"))
    await db_session.commit()
    tenants = nb.tenant("ACME"), nb.tenant("Umbrella")
    _two_customers(nb, tenants=tenants)
    await _import(db_session, admin, filters={"tenant_id": tenants[0]["id"]})
    await db_session.execute(update(VRF).values(route_distinguisher=ACME))
    await db_session.commit()

    await _import(db_session, admin, filters={"tenant_id": tenants[1]["id"]})

    assert await _hosts(db_session) == {
        "MGMT": ACME_HOSTS,
        f"MGMT ({UMBRELLA})": UMBRELLA_HOSTS,
    }


@pytest.mark.asyncio
async def test_one_rd_in_two_installs_does_not_join_their_ip_spaces(
    db_session: AsyncSession, admin: User, nb: NetBoxServer
) -> None:
    """Private RDs repeat. The VRF here is matched by RD, the IP space is not."""
    for name in ("first", "second"):
        nb.rows = {}
        vrf = nb.vrf(name, ACME, id=1)
        nb.prefix(LAN, vrf=vrf)
        nb.address("10.232.0.10/24", f"in-{name}", vrf=vrf)
        await _import(db_session, admin)
    assert await _hosts(db_session) == {"first": ["in-first"], "second": ["in-second"]}
    assert await _links(db_session) == {
        "first": f"first {ACME}",
        "second": f"first {ACME}",
        "Global": None,
    }


@pytest.mark.asyncio
@pytest.mark.parametrize("which", ["MGMT", f"MGMT ({UMBRELLA})"])
async def test_a_vrf_renamed_here_keeps_its_ip_space(
    db_session: AsyncSession, admin: User, nb: NetBoxServer, which: str
) -> None:
    _two_customers(nb)
    await _import(db_session, admin)
    before = await _hosts(db_session)
    await db_session.execute(update(VRF).where(VRF.name == which).values(name="Renamed here"))
    await db_session.commit()

    done = await _commit(db_session, admin, await _preview(db_session))

    assert done.total_created == 0
    assert await _hosts(db_session) == before


@pytest.mark.asyncio
@pytest.mark.parametrize("which", [0, 1])
@pytest.mark.parametrize("made_by", ["hand", "an older release"])
async def test_a_vrf_without_an_rd_renamed_here_keeps_its_ip_space_too(
    db_session: AsyncSession, admin: User, nb: NetBoxServer, which: int, made_by: str
) -> None:
    """Its IP space has its name still, and is linked to the VRF with this NetBox id.

    There is a new one of the old name, without networks. An import by an older
    release made it, with the same id, or a person did.
    """
    _two_customers(nb, rds=(None, None))
    first = await _import(db_session, admin)
    before = await _hosts(db_session)
    vrf = first.vrfs[which]
    renamed = update(VRF).where(VRF.name == vrf.name).values(name="Renamed here")
    await db_session.execute(renamed)
    fields = {"netbox_id": vrf.netbox_id} if made_by == "an older release" else {}
    db_session.add(VRF(name=vrf.name, custom_fields=fields))
    await db_session.commit()

    again = await _preview(db_session)
    assert again.vrfs[which].name == "Renamed here"
    assert (await _commit(db_session, admin, again)).total_created == 0

    # The plan from before the renaming still fits, and makes no second VRF.
    assert (await _commit(db_session, admin, first)).total_created == 0
    assert await _hosts(db_session) == before


@pytest.mark.asyncio
async def test_the_id_alone_does_not_make_two_vrfs_one(
    db_session: AsyncSession, admin: User, nb: NetBoxServer
) -> None:
    """Every NetBox counts from 1. ACME's VRF and its IP space have other names here."""
    for who in ("acme", "umbrella"):
        nb.rows = {}
        vrf = nb.vrf("MGMT", id=1)
        nb.prefix(LAN, vrf=vrf)
        nb.address("10.232.0.10/24", who, vrf=vrf)
        await _import(db_session, admin)
        if who == "acme":
            for model in (VRF, IPSpace):
                named = update(model).where(model.name == "MGMT").values(name="ACME")
                await db_session.execute(named)
            await db_session.commit()
    assert await _hosts(db_session) == {"ACME": ["acme"], "MGMT": ["umbrella"]}


async def _give_rd(
    db: AsyncSession,
    nb: NetBoxServer,
    vrf: dict[str, Any],
    where: str,
    was: str = ACME,
    now: str | None = "65010:11",
) -> None:
    """Another RD for this one VRF, in NetBox or here."""
    if where == "NetBox":
        vrf["rd"] = now
        for kind in ("ipam/prefixes", "ipam/ip-addresses"):
            for row in nb.rows[kind]:
                if row["vrf"]["id"] == vrf["id"]:
                    row["vrf"]["rd"] = now
    else:
        await db.execute(
            update(VRF).where(VRF.route_distinguisher == was).values(route_distinguisher=now)
        )
        await db.commit()


@pytest.mark.asyncio
@pytest.mark.parametrize("renamed_here", [False, True])
@pytest.mark.parametrize(("where", "other"), [("NetBox", "SpatiumDDI"), ("SpatiumDDI", "NetBox")])
async def test_the_preview_asks_about_a_vrf_whose_rd_was_corrected(
    db_session: AsyncSession,
    admin: User,
    nb: NetBoxServer,
    where: str,
    other: str,
    renamed_here: bool,
) -> None:
    """Two installs can have one id, so another RD keeps them apart. A person knows."""
    vrf = nb.vrf("cust-a", ACME)
    nb.prefix(LAN, vrf=vrf)
    nb.address("10.232.0.10/24", "a10", vrf=vrf)
    await _import(db_session, admin)
    here = "Renamed here" if renamed_here else "cust-a"
    await db_session.execute(update(VRF).values(name=here))
    await db_session.commit()

    await _give_rd(db_session, nb, vrf, where)
    plan = await _preview(db_session)

    rds = {where: "65010:11", other: ACME}
    assert plan.warnings[-1] == (
        f"SpatiumDDI has VRFs from NetBox with another RD: '{here}' "
        f"({rds['SpatiumDDI']} here, {rds['NetBox']} in NetBox). "
        "The import takes them for new ones and brings their networks again. If one of them is "
        "the same VRF, give it the right RD on both sides and preview again."
    )
    assert [s.name for s in plan.spaces if s.vrf_name] == [f"cust-a ({rds['NetBox']})"]

    # What it asks for works.
    await _give_rd(db_session, nb, vrf, other)
    assert (await _import(db_session, admin)).warnings == []
    assert await _hosts(db_session) == {"cust-a": ["a10"]}


@pytest.mark.asyncio
@pytest.mark.parametrize("renamed_here", [False, True])
@pytest.mark.parametrize(("where", "other"), [("NetBox", "SpatiumDDI"), ("SpatiumDDI", "NetBox")])
async def test_the_preview_asks_about_a_corrected_rd_that_is_in_a_name_too(
    db_session: AsyncSession,
    admin: User,
    nb: NetBoxServer,
    where: str,
    other: str,
    renamed_here: bool,
) -> None:
    """The second one has its RD behind its name here, and keeps that name."""
    _, umbrella = _two_customers(nb)
    await _import(db_session, admin)
    before = await _hosts(db_session)
    here = "Renamed here" if renamed_here else f"MGMT ({UMBRELLA})"
    second = update(VRF).where(VRF.route_distinguisher == UMBRELLA)
    await db_session.execute(second.values(name=here))
    await db_session.commit()

    await _give_rd(db_session, nb, umbrella, where, UMBRELLA, "65010:22")

    rds = {where: "65010:22", other: UMBRELLA}
    assert (
        f"SpatiumDDI has VRFs from NetBox with another RD: '{here}' "
        f"({rds['SpatiumDDI']} here, {rds['NetBox']} in NetBox)."
    ) in (await _preview(db_session)).warnings[-1]

    # What it asks for works: the VRF and its IP space are found.
    await _give_rd(db_session, nb, umbrella, other, UMBRELLA, "65010:22")
    done = await _commit(db_session, admin, await _preview(db_session))
    assert done.total_created == 0
    assert await _hosts(db_session) == before


@pytest.mark.asyncio
async def test_a_vrf_with_its_rd_in_its_name_is_found_when_netbox_has_none_now(
    db_session: AsyncSession, admin: User, nb: NetBoxServer
) -> None:
    """Its id and its name say it, as for one that has its RD here only as an RD."""
    _, umbrella = _two_customers(nb)
    await _import(db_session, admin)
    before = await _hosts(db_session)

    await _give_rd(db_session, nb, umbrella, "NetBox", UMBRELLA, None)

    assert (await _commit(db_session, admin, await _preview(db_session))).total_created == 0
    assert await _hosts(db_session) == before


@pytest.mark.asyncio
async def test_a_netbox_that_was_set_up_anew_finds_its_vrfs_by_their_rds(
    db_session: AsyncSession, admin: User, nb: NetBoxServer
) -> None:
    """All ids are other ones then. With an RD on both sides nothing comes twice."""
    _two_customers(nb, rds=(None, None))
    first = await _import(db_session, admin)
    before = await _hosts(db_session)
    for vrf, rd in zip(first.vrfs, (ACME, UMBRELLA), strict=True):
        here = update(VRF).where(VRF.name == vrf.name)
        await db_session.execute(here.values(route_distinguisher=rd))
    await db_session.commit()

    nb.rows = {}
    anew = _two_customers(nb)
    assert not {v["id"] for v in anew} & {v.netbox_id for v in first.vrfs}

    assert (await _commit(db_session, admin, await _preview(db_session))).total_created == 0
    assert await _hosts(db_session) == before


@pytest.mark.asyncio
async def test_an_rd_that_moved_to_another_vrf_is_not_asked_about(
    db_session: AsyncSession, admin: User, nb: NetBoxServer
) -> None:
    """The VRF here is found by its RD, so it is no other one's either."""
    old = nb.vrf("cust-a", ACME)
    await _import(db_session, admin)
    old["rd"] = UMBRELLA
    nb.vrf("cust-b", ACME)

    plan = await _preview(db_session)

    assert plan.warnings == [
        f"VRF 'cust-a' (RD {UMBRELLA}) is imported as 'cust-a ({UMBRELLA})': "
        "SpatiumDDI has another VRF called 'cust-a'."
    ]


@pytest.mark.asyncio
async def test_an_ip_space_linked_to_another_vrf_by_hand(
    db_session: AsyncSession, admin: User, nb: NetBoxServer
) -> None:
    """Its link says whose it is, also where the import had made it. The preview names it."""
    vrf = nb.vrf("cust-a")
    nb.prefix(LAN, vrf=vrf)
    nb.address("10.232.0.10/24", "a10", vrf=vrf)
    await _import(db_session, admin)
    core = VRF(name="Core")
    db_session.add(core)
    await db_session.flush()
    link = update(IPSpace).where(IPSpace.name == "cust-a")
    await db_session.execute(link.values(vrf_id=core.id))
    await db_session.commit()

    own = f"cust-a (NetBox id {vrf['id']})"
    plan = await _preview(db_session)
    assert plan.warnings == [
        f"The networks of VRF 'cust-a' (NetBox id {vrf['id']}) go into the IP space '{own}': "
        "the name 'cust-a' is another VRF's.",
        "IP spaces with the name of a VRF are linked to another one: 'cust-a' (to VRF 'Core'). "
        "The import makes new ones and brings the networks again. If they belong in the "
        "one that is here, take its link off for the import and preview again.",
    ]
    assert [s.name for s in plan.spaces if s.vrf_name] == [own]

    # What it asks for works.
    await db_session.execute(link.values(vrf_id=None))
    await db_session.commit()
    done = await _commit(db_session, admin, await _preview(db_session))
    assert done.total_created == 0


@pytest.mark.asyncio
@pytest.mark.parametrize("imported_before", [False, True])
async def test_an_ip_space_that_is_surely_another_ones_is_not_asked_about(
    db_session: AsyncSession, admin: User, nb: NetBoxServer, imported_before: bool
) -> None:
    """ACME's is linked as it should be. To take that link off would join the two."""
    tenants = nb.tenant("ACME"), nb.tenant("Umbrella")
    _two_customers(nb, tenants=tenants)
    acme, umbrella = ({"tenant_id": t["id"]} for t in tenants)
    # Both VRFs were made by hand before, with names of their own.
    db_session.add_all(
        VRF(name=name, route_distinguisher=rd)
        for name, rd in (("acme", ACME), ("umbrella", UMBRELLA))
    )
    await db_session.commit()
    await _import(db_session, admin, filters=acme)
    if imported_before:
        await _import(db_session, admin, filters=umbrella)
        its_own = update(IPSpace).where(IPSpace.name == f"MGMT ({UMBRELLA})")
        await db_session.execute(its_own.values(name="Umbrella, management"))
        await db_session.commit()

    assert (await _preview(db_session, filters=umbrella)).warnings == [
        f"The networks of VRF 'MGMT' (RD {UMBRELLA}) go into the IP space "
        f"'MGMT ({UMBRELLA})': the name 'MGMT' is another VRF's."
    ]


@pytest.mark.asyncio
async def test_an_ip_space_of_a_tenant_is_not_asked_about(
    db_session: AsyncSession, admin: User, nb: NetBoxServer
) -> None:
    """The import does not use it, and says that already: its link does not matter."""
    core, tenant = VRF(name="Core"), Tenant(name="ACME")
    db_session.add_all([core, tenant])
    await db_session.flush()
    db_session.add(IPSpace(name="cust-a", vrf_id=core.id, tenant_id=tenant.id))
    await db_session.commit()
    nb.prefix(LAN, vrf=nb.vrf("cust-a", ACME))
    [said] = (await _import(db_session, admin)).warnings
    assert said.startswith("Tenant 'ACME' has an IP space named 'cust-a'.")


@pytest.mark.asyncio
async def test_two_vrfs_under_other_names_here_get_two_ip_spaces(
    db_session: AsyncSession, admin: User, nb: NetBoxServer
) -> None:
    """Both are here by their RDs, so no VRF here is called MGMT, nor is an IP space."""
    db_session.add_all(
        VRF(name=name, route_distinguisher=rd)
        for name, rd in (("acme", ACME), ("umbrella", UMBRELLA))
    )
    await db_session.commit()
    _two_customers(nb)

    await _import(db_session, admin)

    assert await _hosts(db_session) == {
        "MGMT": ACME_HOSTS,
        f"MGMT ({UMBRELLA})": UMBRELLA_HOSTS,
    }
    assert await _vrfs(db_session) == {"acme": ACME, "umbrella": UMBRELLA}


@pytest.mark.asyncio
async def test_a_free_vrf_name_does_not_open_the_other_ones_ip_space(
    db_session: AsyncSession, admin: User, nb: NetBoxServer
) -> None:
    """ACME's VRF was renamed here, its IP space was not. Then Umbrella's comes."""
    tenants = nb.tenant("ACME"), nb.tenant("Umbrella")
    _two_customers(nb, tenants=tenants)
    await _import(db_session, admin, filters={"tenant_id": tenants[0]["id"]})
    await db_session.execute(update(VRF).values(name="ACME, management"))
    await db_session.commit()

    plan = await _import(db_session, admin, filters={"tenant_id": tenants[1]["id"]})

    assert await _hosts(db_session) == {
        "MGMT": ACME_HOSTS,
        f"MGMT ({UMBRELLA})": UMBRELLA_HOSTS,
    }
    assert plan.warnings[0] == (
        f"The networks of VRF 'MGMT' (RD {UMBRELLA}) go into the IP space "
        f"'MGMT ({UMBRELLA})': the name 'MGMT' is another VRF's."
    )


@pytest.mark.asyncio
async def test_an_ip_space_made_for_the_first_is_not_the_seconds(
    db_session: AsyncSession, admin: User, nb: NetBoxServer
) -> None:
    """An IP space made by hand carries no link, but it has the first VRF's name."""
    db_session.add(IPSpace(name="MGMT"))
    await db_session.commit()
    tenants = nb.tenant("ACME"), nb.tenant("Umbrella")
    _two_customers(nb, tenants=tenants)
    for tenant in tenants:
        await _import(db_session, admin, filters={"tenant_id": tenant["id"]})
    assert await _hosts(db_session) == {
        "MGMT": ACME_HOSTS,
        f"MGMT ({UMBRELLA})": UMBRELLA_HOSTS,
    }


@pytest.mark.asyncio
@pytest.mark.parametrize("gone_here_too", [False, True])
@pytest.mark.parametrize("rds", [(ACME, UMBRELLA), (None, None)])
async def test_the_second_does_not_move_in_when_the_first_is_gone(
    db_session: AsyncSession,
    client: AsyncClient,
    admin: User,
    nb: NetBoxServer,
    rds: tuple[str | None, str | None],
    gone_here_too: bool,
) -> None:
    """The name is free then, but the second one has a VRF and an IP space already."""
    first, _ = _two_customers(nb, rds=rds)
    await _import(db_session, admin)
    nb.rows["ipam/vrfs"].remove(first)
    for kind in ("ipam/prefixes", "ipam/ip-addresses"):
        nb.rows[kind] = [r for r in nb.rows[kind] if r["vrf"]["id"] != first["id"]]
    if gone_here_too:
        for model, url in ((IPSpace, "ipam/spaces/{}"), (VRF, "vrfs/{}?force=true")):
            row = select(model.id).where(model.name == "MGMT")
            row_id = (await db_session.execute(row)).scalar_one()
            gone = await client.delete(f"/api/v1/{url.format(row_id)}", headers=bearer(admin))
            assert gone.status_code == 204, gone.text
    before = await _hosts(db_session)
    assert len(before) == 2 - gone_here_too

    plan = await _import(db_session, admin)

    assert plan.warnings == []
    assert await _hosts(db_session) == before
    assert len(await _links(db_session)) == 3 - gone_here_too


@pytest.mark.asyncio
@pytest.mark.parametrize("action", ["skip", "overwrite"])
@pytest.mark.parametrize("rds", [(ACME, UMBRELLA), (None, None)])
@pytest.mark.parametrize("names", [("MGMT", "ACME"), ("ACME", "MGMT")])
async def test_a_vrf_renamed_in_netbox_leaves_the_others_ip_space_alone(
    db_session: AsyncSession,
    admin: User,
    nb: NetBoxServer,
    names: tuple[str, str],
    rds: tuple[str | None, str | None],
    action: ConflictAction,
) -> None:
    """The older one gives the name up, or takes it. Only its own networks come again."""
    first, _ = _two_customers(nb, rds=rds)
    first["name"] = names[0]
    await _import(db_session, admin)
    before = await _hosts(db_session)
    assert sorted(before.values()) == [ACME_HOSTS, UMBRELLA_HOSTS]

    first["name"] = names[1]
    for _ in range(2):
        await _commit(db_session, admin, await _preview(db_session), action=action)
        after = await _hosts(db_session)
        assert {space: after.pop(space) for space in before} == before
        assert list(after.values()) == [ACME_HOSTS]


@pytest.mark.asyncio
async def test_a_rerun_after_an_import_that_joined_them(
    db_session: AsyncSession, admin: User, nb: NetBoxServer
) -> None:
    """The first keeps what it has, the second gets its own VRF, space and all its hosts.

    What the earlier import left of the second one in the first one's subnet is
    not told from the first one's hosts, and stays.
    """
    acme, _ = _two_customers(nb)
    rows = nb.rows
    nb.rows = {
        "ipam/vrfs": [acme],
        "ipam/prefixes": rows["ipam/prefixes"][:1],
        "ipam/ip-addresses": [
            {**r, "vrf": rows["ipam/ip-addresses"][0]["vrf"]}
            for r in rows["ipam/ip-addresses"]
            if r["dns_name"] != "umbrella10.example.com"
        ],
    }
    await _import(db_session, admin)
    assert await _hosts(db_session) == {"MGMT": [*ACME_HOSTS, "umbrella12", "umbrella13"]}

    nb.rows = rows
    await _import(db_session, admin)

    assert await _hosts(db_session) == {
        "MGMT": [*ACME_HOSTS, "umbrella12", "umbrella13"],
        f"MGMT ({UMBRELLA})": UMBRELLA_HOSTS,
    }


# ── A plan that no longer fits ─────────────────────────────────────────── #


async def _refused(
    db: AsyncSession, admin: User, plan: ImportPreview, name: str, **kw: Any
) -> None:
    before = await _hosts(db)
    with pytest.raises(ValueError, match="Preview the import again") as refusal:
        await commit_import(db, preview=plan, conflict_actions={}, actor=admin, **kw)
    assert repr(name) in str(refusal.value)
    assert await _hosts(db) == before


@pytest.mark.asyncio
@pytest.mark.parametrize("single", [False, True])
async def test_a_plan_made_before_the_other_import_is_refused(
    db_session: AsyncSession, admin: User, nb: NetBoxServer, single: bool
) -> None:
    """Two tenants previewed side by side: both plans say MGMT."""
    into: dict[str, Any] = {}
    if single:
        target = IPSpace(name="target")
        db_session.add(target)
        await db_session.commit()
        into = {"space_strategy": "single", "target_space_id": target.id}
    tenants = nb.tenant("ACME"), nb.tenant("Umbrella")
    _two_customers(nb, tenants=tenants)
    acme, umbrella = [
        await _preview(db_session, filters={"tenant_id": t["id"]}, **into) for t in tenants
    ]
    await _commit(db_session, admin, acme, **into)

    await _refused(db_session, admin, umbrella, "MGMT", **into)

    await _import(db_session, admin, filters={"tenant_id": tenants[1]["id"]}, **into)
    assert await _vrfs(db_session) == {"MGMT": ACME, f"MGMT ({UMBRELLA})": UMBRELLA}
    if not single:
        assert await _hosts(db_session) == {
            "MGMT": ACME_HOSTS,
            f"MGMT ({UMBRELLA})": UMBRELLA_HOSTS,
        }
    # The plan that was committed may be committed again: it still fits.
    assert (await _commit(db_session, admin, acme, **into)).total_created == 0


@pytest.mark.asyncio
async def test_a_plan_from_before_this_release_is_refused(
    db_session: AsyncSession, admin: User
) -> None:
    """One left open in a browser over the upgrade has two spaces of one name."""
    same = [ImportedVRF(name="MGMT", rd=rd) for rd in (ACME, UMBRELLA)]
    spaces = [ImportedSpace(name="MGMT", vrf_name="MGMT") for _ in same]
    await _refused(
        db_session, admin, ImportPreview(source="netbox", vrfs=same, spaces=spaces), "MGMT"
    )

    swallowed = ImportPreview(
        source="netbox",
        vrfs=[ImportedVRF(name="Global", rd=ACME)],
        spaces=[
            ImportedSpace(name="Global", vrf_name="Global"),
            ImportedSpace(name="Global", is_default=True),
        ],
    )
    await _refused(db_session, admin, swallowed, "Global")

    # Nor when both VRFs are here, and the name could mean either.
    db_session.add_all(
        VRF(name=name, route_distinguisher=rd)
        for name, rd in (("acme", ACME), ("umbrella", UMBRELLA))
    )
    await db_session.commit()
    spaces = [ImportedSpace(name=name, vrf_name="MGMT") for name in ("one", "two")]
    await _refused(
        db_session, admin, ImportPreview(source="netbox", vrfs=same, spaces=spaces), "MGMT"
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("rd", ["65099:1", None])
async def test_an_ip_space_that_went_to_another_vrf_is_refused(
    db_session: AsyncSession, admin: User, nb: NetBoxServer, rd: str | None
) -> None:
    vrf = nb.vrf("cust-a", ACME)
    nb.prefix(LAN, vrf=vrf)
    nb.address("10.232.0.10/24", "a10", vrf=vrf)
    plan = await _preview(db_session)
    other = VRF(name="another", route_distinguisher=rd)
    db_session.add(other)
    await db_session.flush()
    db_session.add(IPSpace(name="cust-a", vrf_id=other.id))
    await db_session.commit()

    await _refused(db_session, admin, plan, "cust-a")

    await _import(db_session, admin)
    assert await _hosts(db_session) == {f"cust-a ({ACME})": ["a10"]}


@pytest.mark.asyncio
async def test_a_plan_made_by_hand_still_goes_through(
    db_session: AsyncSession, admin: User
) -> None:
    """The API takes one with no ids, no VRFs, or a VRF that is here under another name."""
    db_session.add(VRF(name="here", route_distinguisher=ACME))
    space = IPSpace(name="target")
    db_session.add(space)
    await db_session.commit()
    plan = ImportPreview(
        source="netbox",
        vrfs=[ImportedVRF(name="there", rd=ACME), ImportedVRF(name="new")],
        spaces=[ImportedSpace(name="there", vrf_name="there"), ImportedSpace(name="loose")],
        subnets=[ImportedSubnet(network=LAN, space_name="there")],
        addresses=[ImportedAddress(address="10.232.0.10", space_name="there", hostname="x10")],
    )
    await _commit(db_session, admin, plan)
    assert await _hosts(db_session) == {"there": ["x10"]}
    assert (await _links(db_session))["there"] == f"here {ACME}"

    bare = ImportPreview(source="netbox", subnets=[ImportedSubnet(network=LAN)])
    await _commit(db_session, admin, bare, "single", target_space_id=space.id)


@pytest.mark.asyncio
async def test_the_api_refuses_it_with_a_422(
    db_session: AsyncSession, client: AsyncClient, admin: User, nb: NetBoxServer
) -> None:
    headers = bearer(admin)
    tenants = nb.tenant("ACME"), nb.tenant("Umbrella")
    _two_customers(nb, tenants=tenants)
    api, plans = "/api/v1/ipam/import/netbox", []
    for tenant in tenants:
        body = {"base_url": URL, "token": TOKEN, "filters": {"tenant_id": tenant["id"]}}
        answer = await client.post(f"{api}/preview", json=body, headers=headers)
        assert answer.status_code == 200, answer.text
        plans.append(answer.json())

    codes = [
        (await client.post(f"{api}/commit", json={"plan": plan}, headers=headers)).status_code
        for plan in plans
    ]

    assert codes == [200, 422]
    assert await _hosts(db_session) == {"MGMT": ACME_HOSTS}


@pytest.mark.asyncio
async def test_the_copilots_card_and_result_say_it_too(
    db_session: AsyncSession, admin: User, nb: NetBoxServer
) -> None:
    """Its import has no preview page: what a person approves is the card."""
    _two_customers(nb)
    for last in range(1, 30):
        nb.ip_range(f"10.232.0.{last}/24", f"10.232.0.{last}/24")
    said = (await _preview(db_session)).warnings
    assert len(said) == 30
    op = get_operation("commit_netbox_import")
    assert op is not None
    args = op.args_model(base_url=URL, token=TOKEN)

    card = (await op.preview(db_session, admin, args)).preview_text
    done = await op.apply(db_session, admin, args)

    assert card is not None
    assert card.split("\n") == [
        "Import 2 subnet(s) / 5 address(es) / 0 block(s) / 2 VRF(s) from netbox",
        *said[:20],
        "And 10 more warnings.",
    ]
    assert done["warnings"] == said[:20]


# ── Two commits side by side ───────────────────────────────────────────── #


def _overtake(mp: pytest.MonkeyPatch, step: str, admin: User, plan: ImportPreview) -> None:
    """Another session commits all of ``plan`` while the next commit is at ``step``."""
    real = getattr(importer, step)

    async def overtaken(*args: Any, **kw: Any) -> Any:
        mp.setattr(importer, step, real)
        done = await real(*args, **kw)
        async with _TestSessionLocal() as other:
            await _commit(other, admin, plan)
        return done

    mp.setattr(importer, step, overtaken)


async def _late(db: AsyncSession, admin: User, plan: ImportPreview, *kinds: str) -> None:
    """Commit ``plan`` after all. What would have joined the other import has failed."""
    done = await commit_import(db, preview=plan, conflict_actions={}, actor=admin)
    assert await _hosts(db) == {"MGMT": ACME_HOSTS}
    failed = {e.kind: e.error or "" for e in done.entities if e.action_taken == "failed"}
    assert set(failed) == {*kinds, "subnet", "ip_address"}
    assert all("Preview the import again" in failed[kind] for kind in kinds), failed


@pytest.mark.asyncio
@pytest.mark.parametrize("step", ["_commit_customer", "_find_vrf"])
@pytest.mark.parametrize("rds", [(ACME, UMBRELLA), (None, None)])
async def test_two_tenants_committed_at_once_stay_two(
    db_session: AsyncSession,
    admin: User,
    nb: NetBoxServer,
    monkeypatch: pytest.MonkeyPatch,
    rds: tuple[str | None, str | None],
    step: str,
) -> None:
    """The names are checked at the start, and the other import takes one after that."""
    tenants = nb.tenant("ACME"), nb.tenant("Umbrella")
    vrfs = _two_customers(nb, rds=rds, tenants=tenants)
    acme, umbrella = [await _preview(db_session, filters={"tenant_id": t["id"]}) for t in tenants]
    _overtake(monkeypatch, step, admin, acme)

    await _late(db_session, admin, umbrella, "vrf", "ip_space")

    await _import(db_session, admin, filters={"tenant_id": tenants[1]["id"]})
    second = f"MGMT ({rds[1] or 'NetBox id ' + str(vrfs[1]['id'])})"
    assert await _hosts(db_session) == {"MGMT": ACME_HOSTS, second: UMBRELLA_HOSTS}


@pytest.mark.asyncio
async def test_an_ip_space_that_is_made_during_the_commit_is_not_shared(
    db_session: AsyncSession, admin: User, nb: NetBoxServer, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Both VRFs are here under other names, and both plans make the IP space MGMT."""
    db_session.add_all(
        VRF(name=name, route_distinguisher=rd)
        for name, rd in (("acme", ACME), ("umbrella", UMBRELLA))
    )
    await db_session.commit()
    tenants = nb.tenant("ACME"), nb.tenant("Umbrella")
    _two_customers(nb, tenants=tenants)
    acme, umbrella = [await _preview(db_session, filters={"tenant_id": t["id"]}) for t in tenants]
    _overtake(monkeypatch, "_commit_customer", admin, acme)

    await _late(db_session, admin, umbrella, "ip_space")

    await _import(db_session, admin, filters={"tenant_id": tenants[1]["id"]})
    assert await _hosts(db_session) == {
        "MGMT": ACME_HOSTS,
        f"MGMT ({UMBRELLA})": UMBRELLA_HOSTS,
    }


@pytest.mark.asyncio
async def test_one_plan_committed_twice_at_once_is_one_import(
    db_session: AsyncSession, admin: User, nb: NetBoxServer, monkeypatch: pytest.MonkeyPatch
) -> None:
    _two_customers(nb)
    plan = await _preview(db_session)
    _overtake(monkeypatch, "_find_vrf", admin, plan)
    assert (await _commit(db_session, admin, plan)).total_created == 0
    assert await _hosts(db_session) == {
        "MGMT": ACME_HOSTS,
        f"MGMT ({UMBRELLA})": UMBRELLA_HOSTS,
    }


@pytest.mark.asyncio
async def test_a_section_is_not_one_vrfs_so_it_is_imported_all_the_same(
    db_session: AsyncSession, admin: User, monkeypatch: pytest.MonkeyPatch
) -> None:
    """phpIPAM: only the VRF waits for the next preview, and the section's link with it."""
    plan = ImportPreview(
        source="phpipam",
        vrfs=[ImportedVRF(name="MGMT", rd=UMBRELLA)],
        spaces=[ImportedSpace(name="Umbrella", vrf_name="MGMT")],
        subnets=[ImportedSubnet(network=LAN, space_name="Umbrella")],
        addresses=[ImportedAddress(address="10.232.0.10", space_name="Umbrella", hostname="u10")],
    )
    other = ImportPreview(source="phpipam", vrfs=[ImportedVRF(name="MGMT", rd=ACME)])
    _overtake(monkeypatch, "_find_vrf", admin, other)
    done = await commit_import(
        db_session, preview=plan, conflict_actions={}, space_strategy="per_section", actor=admin
    )
    assert [e.kind for e in done.entities if e.action_taken == "failed"] == ["vrf"]
    assert await _hosts(db_session) == {"Umbrella": ["u10"]}
    assert (await _links(db_session))["Umbrella"] is None


@pytest.mark.asyncio
async def test_a_customer_that_is_gone_before_its_vrf_is_a_failure_and_no_endless_loop(
    db_session: AsyncSession, admin: User, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The database refuses the VRF, and no other one has its name."""
    real = importer._find_vrf

    async def gone(db: AsyncSession, name: str, rd: str | None) -> VRF | None:
        async with _TestSessionLocal() as other:
            await other.execute(delete(Customer))
            await other.commit()
        return await real(db, name, rd)

    monkeypatch.setattr(importer, "_find_vrf", gone)
    plan = ImportPreview(
        source="netbox",
        customers=[ImportedCustomer(name="ACME")],
        vrfs=[ImportedVRF(name="MGMT", rd=ACME, customer_name="ACME")],
    )
    done = await commit_import(db_session, preview=plan, conflict_actions={}, actor=admin)
    failed = [(e.kind, e.error or "") for e in done.entities if e.action_taken == "failed"]
    assert [kind for kind, _ in failed] == ["vrf"]
    assert "customer" in failed[0][1]


@pytest.mark.asyncio
async def test_a_vrf_that_fails_for_another_reason_keeps_its_networks(
    db_session: AsyncSession, admin: User, nb: NetBoxServer
) -> None:
    vrf = nb.vrf("cust-a", "6" * 65)  # longer than an RD can be here
    nb.prefix(LAN, vrf=vrf)
    nb.address("10.232.0.10/24", "a10", vrf=vrf)
    plan = await _preview(db_session)
    done = await commit_import(db_session, preview=plan, conflict_actions={}, actor=admin)
    assert [e.kind for e in done.entities if e.action_taken == "failed"] == ["vrf"]
    assert await _hosts(db_session) == {"cust-a": ["a10"]}


# ── phpIPAM: the same names, the same commit ───────────────────────────── #


class _Phpipam:
    """Two sections; the first holds both customers, the second one of them."""

    names: tuple[str, str] = ("MGMT", "MGMT")
    rds: tuple[str, str] = (ACME, UMBRELLA)
    mask = "24"
    vrf_of_the_second_section = 2

    def __init__(self, **_kw: Any) -> None:
        pass

    async def __aenter__(self) -> _Phpipam:
        return self

    async def __aexit__(self, *_exc: Any) -> None:
        return None

    async def get_data(self, _path: str) -> Any:
        return None

    async def get_list(self, path: str) -> list[dict[str, Any]]:
        def subnet(row: int, vrf: int) -> dict[str, Any]:
            lan = {"subnet": "10.232.0.0", "mask": self.mask}
            return {"id": str(row), **lan, "vrfId": str(vrf)}

        def host(name: str, last: int) -> dict[str, Any]:
            return {"id": f"9{last}", "ip": f"10.232.0.{last}", "hostname": name, "tag": "2"}

        return {
            "/sections/": [{"id": "1", "name": "Customers"}, {"id": "2", "name": "Umbrella only"}],
            "/vrf/": [
                {"vrfId": str(n), "name": self.names[n - 1], "rd": self.rds[n - 1]} for n in (1, 2)
            ],
            "/sections/1/subnets/": [subnet(10, 1), subnet(11, 2)],
            "/sections/2/subnets/": [subnet(20, self.vrf_of_the_second_section)],
            "/subnets/10/addresses/": [host("acme10", 10), host("acme11", 11)],
            "/subnets/11/addresses/": [host("umbrella10", 10), host("umbrella12", 12)],
            "/subnets/20/addresses/": [host("umbrella20", 20)],
        }.get(path, [])


async def _phpipam_preview(db: AsyncSession) -> ImportPreview:
    return await preview_phpipam_import(
        db, base_url="https://ipam.test", app_id="spatium", token="t"
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("rds", "second"),
    [((ACME, UMBRELLA), "MGMT (65010:2)"), (("", ""), "MGMT (phpIPAM id 2)")],
)
async def test_phpipam_keeps_two_vrfs_of_one_name_apart(
    db_session: AsyncSession,
    admin: User,
    monkeypatch: pytest.MonkeyPatch,
    rds: tuple[str, str],
    second: str,
) -> None:
    monkeypatch.setattr(ipam_preview, "PhpipamClient", _Phpipam)
    monkeypatch.setattr(_Phpipam, "rds", rds)

    plan = await _phpipam_preview(db_session)
    assert plan.warnings[0] == (
        "phpIPAM has 2 VRFs called 'MGMT'. Each becomes a VRF of its own: "
        + (f"'MGMT' (RD {ACME})" if rds[0] else "'MGMT' (phpIPAM id 1)")
        + f", '{second}'."
    )
    await _commit(db_session, admin, plan, "per_section")

    assert await _hosts(db_session) == {
        "Customers / MGMT": ["acme10", "acme11"],
        f"Customers / {second}": ["umbrella10", "umbrella12"],
        "Umbrella only": ["umbrella20"],
    }
    links = await _links(db_session)
    assert links["Customers / MGMT"] == f"MGMT {rds[0] or '-'}"
    assert links[f"Customers / {second}"] == f"{second} {rds[1] or '-'}"
    assert links["Umbrella only"] == f"{second} {rds[1] or '-'}"

    again = await _phpipam_preview(db_session)
    assert (await _commit(db_session, admin, again, "per_section")).total_created == 0

    # An IP space is its section's, whatever VRF the section's subnet is in now.
    monkeypatch.setattr(_Phpipam, "vrf_of_the_second_section", 1)
    again = await _phpipam_preview(db_session)
    assert (await _commit(db_session, admin, again, "per_section")).total_created == 0
    monkeypatch.setattr(_Phpipam, "vrf_of_the_second_section", 2)

    # A VRF renamed here is found by its RD, and does not rename the space.
    await db_session.execute(update(VRF).where(VRF.name == second).values(name="Renamed here"))
    await db_session.commit()
    again = await _phpipam_preview(db_session)
    assert [s.name for s in again.spaces] == [s.name for s in plan.spaces]
    if rds[1]:
        assert (await _commit(db_session, admin, again, "per_section")).total_created == 0


class _WithOffices(_Phpipam):
    """Each section has a network in no VRF too, so each of its VRFs has its own IP space."""

    gone: tuple[int, ...] = ()  # the VRFs that are not there, nor are their networks

    async def get_list(self, path: str) -> list[dict[str, Any]]:
        rows = await super().get_list(path)
        for section, row in ((1, "12"), (2, "21")):
            if path == f"/sections/{section}/subnets/":
                rows.append({"id": row, "subnet": "10.232.0.0", "mask": "24", "vrfId": "0"})
            if path == f"/subnets/{row}/addresses/":
                rows = [{"id": row, "ip": "10.232.0.30", "hostname": f"office{section}"}]
        return [r for r in rows if int(r.get("vrfId", "0")) not in self.gone]


def _phpipam_has(
    mp: pytest.MonkeyPatch, *names: str, rds: tuple[str, str], gone: tuple[int, ...] = ()
) -> None:
    mp.setattr(ipam_preview, "PhpipamClient", _WithOffices)
    mp.setattr(_WithOffices, "names", names)
    mp.setattr(_WithOffices, "rds", rds)
    mp.setattr(_WithOffices, "gone", gone)


_BOTH, _ACME, _UMBRELLA = (), (2,), (1,)  # who is there, as the one that is gone


@pytest.mark.asyncio
@pytest.mark.parametrize("action", ["skip", "overwrite"])
@pytest.mark.parametrize("rds", [(ACME, UMBRELLA), ("", "")])
@pytest.mark.parametrize(
    ("names", "there", "then", "there_then", "new"),
    [
        (("MGMT", "MGMT"), _BOTH, ("MGMT", "MGMT"), _UMBRELLA, []),
        (("MGMT", "MGMT"), _BOTH, ("ACME", "MGMT"), _BOTH, ["acme"]),
        (("ACME", "MGMT"), _BOTH, ("MGMT", "MGMT"), _BOTH, ["acme"]),
        (("MGMT", "MGMT"), _ACME, ("MGMT", "MGMT"), _UMBRELLA, ["umbrella", "umbrella"]),
    ],
    ids=["deleted", "renamed", "renamed to the same", "replaced"],
)
async def test_phpipam_a_vrf_does_not_move_into_the_ip_space_of_its_namesake(
    db_session: AsyncSession,
    admin: User,
    monkeypatch: pytest.MonkeyPatch,
    names: tuple[str, str],
    there: tuple[int, ...],
    then: tuple[str, str],
    there_then: tuple[int, ...],
    new: list[str],
    rds: tuple[str, str],
    action: ConflictAction,
) -> None:
    """The name alone is free in phpIPAM then. What is here stays as it is."""
    _phpipam_has(monkeypatch, *names, rds=rds, gone=there)
    await _commit(db_session, admin, await _phpipam_preview(db_session), "per_section")
    before = await _hosts(db_session)
    second = "MGMT" if names[0] != names[1] else f"MGMT ({rds[1] or 'phpIPAM id 2'})"
    assert before == {
        "Customers": ["office1"],
        "Umbrella only": ["office2"],
        f"Customers / {names[0]}": ["acme10", "acme11"],
    } | (
        {}
        if there == _ACME
        else {
            f"Customers / {second}": ["umbrella10", "umbrella12"],
            f"Umbrella only / {second}": ["umbrella20"],
        }
    )

    _phpipam_has(monkeypatch, *then, rds=rds, gone=there_then)
    for _ in range(2):
        again = await _phpipam_preview(db_session)
        done = await _commit(db_session, admin, again, "per_section", action)
        after = await _hosts(db_session)
        assert {space: after.pop(space, None) for space in before} == before
        # Each in an IP space of its own, that is linked to its own VRF.
        assert sorted(hosts[0][:-2] for hosts in after.values()) == new
        links = await _links(db_session)
        assert len({links[space] for space in after}) == len(set(new))
    assert done.total_created == 0


@pytest.mark.asyncio
@pytest.mark.parametrize("what", ["RD corrected", "linked to another VRF by hand"])
async def test_phpipam_an_ip_space_that_can_be_the_vrfs_own_is_kept(
    db_session: AsyncSession, admin: User, monkeypatch: pytest.MonkeyPatch, what: str
) -> None:
    """Nothing says that its networks are another VRF's, so they do not come again."""
    _phpipam_has(monkeypatch, "cust-a", "cust-b", rds=(ACME, ""))
    await _commit(db_session, admin, await _phpipam_preview(db_session), "per_section")
    before = await _hosts(db_session)

    if what == "RD corrected":
        _phpipam_has(monkeypatch, "cust-a", "cust-b", rds=("65010:11", ""))
    else:
        core = VRF(name="Core")
        db_session.add(core)
        await db_session.flush()
        link = update(IPSpace).where(IPSpace.vrf_id.is_not(None))
        await db_session.execute(link.values(vrf_id=core.id))
        await db_session.commit()

    again = await _phpipam_preview(db_session)
    await _commit(db_session, admin, again, "per_section")
    assert await _hosts(db_session) == before


@pytest.mark.asyncio
@pytest.mark.parametrize("gone", [_BOTH, _ACME, _UMBRELLA])
@pytest.mark.parametrize("names", [("RED", "BLUE"), ("MGMT", "MGMT")])
async def test_phpipam_two_vrfs_with_one_rd_stay_two(
    db_session: AsyncSession,
    admin: User,
    monkeypatch: pytest.MonkeyPatch,
    names: tuple[str, str],
    gone: tuple[int, ...],
) -> None:
    """phpIPAM asks no RD to be unique, and VRFs here need not have one of their own either."""
    _phpipam_has(monkeypatch, *names, rds=(ACME, ACME))
    plan = await _phpipam_preview(db_session)
    await _commit(db_session, admin, plan, "per_section")

    # Each has its own VRF, as the preview says, and each IP space the one that it names.
    assert len(plan.vrfs) == 2
    assert await _vrfs(db_session) == {v.name: ACME for v in plan.vrfs}
    links = {s.name: s.vrf_name and f"{s.vrf_name} {ACME}" for s in plan.spaces}
    assert await _links(db_session) == links
    before = await _hosts(db_session)
    assert sorted(before.values()) == [
        ["acme10", "acme11"],
        ["office1"],
        ["office2"],
        ["umbrella10", "umbrella12"],
        ["umbrella20"],
    ]

    # The next time each finds its own, also when the other one is not there any more.
    _phpipam_has(monkeypatch, *names, rds=(ACME, ACME), gone=gone)
    done = await _commit(db_session, admin, await _phpipam_preview(db_session), "per_section")
    assert done.total_created == 0
    assert (await _hosts(db_session), await _links(db_session)) == (before, links)


@pytest.mark.asyncio
@pytest.mark.parametrize("names", [("RED", "BLUE"), ("MGMT", "MGMT")])
async def test_phpipam_a_new_vrf_does_not_take_the_one_with_its_rd(
    db_session: AsyncSession, admin: User, monkeypatch: pytest.MonkeyPatch, names: tuple[str, str]
) -> None:
    """Only the second one is here, and the new one is before it in the plan."""
    _phpipam_has(monkeypatch, *names, rds=(ACME, ACME), gone=_UMBRELLA)
    await _commit(db_session, admin, await _phpipam_preview(db_session), "per_section")
    hosts, linked = await _hosts(db_session), await _links(db_session)

    _phpipam_has(monkeypatch, *names, rds=(ACME, ACME))
    plan = await _phpipam_preview(db_session)
    await _commit(db_session, admin, plan, "per_section")

    assert len(plan.vrfs) == 2
    assert await _vrfs(db_session) == {v.name: ACME for v in plan.vrfs}
    links = {s.name: s.vrf_name and f"{s.vrf_name} {ACME}" for s in plan.spaces}
    assert await _links(db_session) == links == linked | links
    after = await _hosts(db_session)
    assert {space: after.pop(space) for space in hosts} == hosts
    assert list(after.values()) == [["acme10", "acme11"]]


@pytest.mark.asyncio
async def test_phpipam_vrfs_with_one_rd_can_be_imported_again(
    db_session: AsyncSession, admin: User, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A section that is in one of the two alone is linked to that one."""
    monkeypatch.setattr(ipam_preview, "PhpipamClient", _Phpipam)
    monkeypatch.setattr(_Phpipam, "names", ("RED", "BLUE"))
    monkeypatch.setattr(_Phpipam, "rds", (ACME, ACME))
    apart = {
        "Customers / RED": ["acme10", "acme11"],
        "Customers / BLUE": ["umbrella10", "umbrella12"],
        "Umbrella only": ["umbrella20"],
    }
    for _ in range(2):
        done = await _commit(db_session, admin, await _phpipam_preview(db_session), "per_section")
        assert await _hosts(db_session) == apart
    assert done.total_created == 0
    assert await _links(db_session) == {
        "Customers / RED": f"RED {ACME}",
        "Customers / BLUE": f"BLUE {ACME}",
        "Umbrella only": f"BLUE {ACME}",
    }


@pytest.mark.asyncio
async def test_phpipam_vrfs_with_one_rd_that_shared_a_vrf_can_be_imported_again(
    db_session: AsyncSession, admin: User, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Older releases made one VRF of the two, and an IP space for each of them."""
    _phpipam_has(monkeypatch, "RED", "BLUE", rds=(ACME, ACME))
    await _commit(db_session, admin, await _phpipam_preview(db_session), "per_section")
    before = await _hosts(db_session)
    red = (await db_session.execute(select(VRF.id).where(VRF.name == "RED"))).scalar_one()
    link = update(IPSpace).where(IPSpace.vrf_id.is_not(None))
    await db_session.execute(link.values(vrf_id=red))
    await db_session.execute(delete(VRF).where(VRF.name == "BLUE"))
    await db_session.commit()

    plan = await _phpipam_preview(db_session)
    assert [c.existing_id for c in plan.conflicts if c.kind == "vrf"] == [str(red)]
    done = await _commit(db_session, admin, plan, "per_section")
    created = [(e.kind, e.action_taken) for e in done.entities if e.action_taken != "skipped"]
    assert created == [("vrf", "created")]
    assert await _vrfs(db_session) == {"RED": ACME, "BLUE": ACME}
    assert await _hosts(db_session) == before

    plan = await _phpipam_preview(db_session)
    assert len({c.existing_id for c in plan.conflicts if c.kind == "vrf"}) == 2
    assert (await _commit(db_session, admin, plan, "per_section")).total_created == 0


@pytest.mark.asyncio
async def test_the_copilot_says_it_of_phpipam_too(
    db_session: AsyncSession, admin: User, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(ipam_preview, "PhpipamClient", _Phpipam)
    op = get_operation("commit_phpipam_import")
    assert op is not None
    args = op.args_model(base_url="https://ipam.test", app_id="spatium", token="t")

    # Nothing that can be imported: the preview knows why.
    monkeypatch.setattr(_Phpipam, "mask", "99")
    said = (await _phpipam_preview(db_session)).warnings
    assert sum("is unparseable; skipped" in w for w in said) == 3
    card = await op.preview(db_session, admin, args)
    assert (card.ok, card.detail.split("\n")) == (
        False,
        ["No IPAM rows found to import from phpIPAM", *said],
    )
    with pytest.raises(ValueError) as refusal:
        await op.apply(db_session, admin, args)
    assert str(refusal.value) == card.detail

    monkeypatch.setattr(_Phpipam, "mask", "24")
    said = (await _phpipam_preview(db_session)).warnings
    assert said[0].startswith("phpIPAM has 2 VRFs called 'MGMT'.")
    card = await op.preview(db_session, admin, args)
    assert (card.preview_text or "").split("\n")[1:] == said
    assert (await op.apply(db_session, admin, args))["warnings"] == said
