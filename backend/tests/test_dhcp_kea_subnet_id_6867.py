"""#6867 - a scope keeps its Kea subnet id when its subnet's CIDR changes.

Kea files every lease under a numeric subnet id. The agent made it from the
CIDR, so a resize made a new subnet of it and every lease stopped counting. The
number is now stored on the scope, sent in the config bundle, and filled at the
upgrade with exactly the number the agent already makes.
"""

from __future__ import annotations

import importlib.util
import pathlib
import sys
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from alembic.migration import MigrationContext
from alembic.operations import Operations
from alembic.script import ScriptDirectory
from httpx import AsyncClient
from sqlalchemy import Connection, select, text, update
from sqlalchemy import inspect as sa_inspect
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dhcp import DHCPScope, DHCPServer, DHCPServerGroup
from app.models.ipam import IPBlock, IPSpace, Subnet
from app.models.kea_subnet_id import kea_subnet_id_for
from app.services.dhcp.agent_bundle import wire_bundle
from app.services.dhcp.config_bundle import build_config_bundle
from tests.test_dhcp_static_readdress_live_lease import _superadmin_token

_ROOT = pathlib.Path(__file__).resolve().parents[2]
_AGENT = _ROOT / "agent" / "dhcp"
_MIGRATION = (
    pathlib.Path(__file__).resolve().parents[1]
    / "alembic"
    / "versions"
    / "b4e1c7a92d35_dhcp_scope_kea_subnet_id.py"
)


def _agent_render() -> Any:
    """The agent's own renderer, the code that decides the id in Kea."""
    if str(_AGENT) not in sys.path:
        sys.path.insert(0, str(_AGENT))
    from spatium_dhcp_agent import render_kea

    return render_kea


def _migration() -> Any:
    spec = importlib.util.spec_from_file_location("_kea_subnet_id", _MIGRATION)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _run(conn: Connection, fn_name: str) -> None:
    mod = _migration()
    with Operations.context(MigrationContext.configure(conn)):
        getattr(mod, fn_name)()


# ── helpers ────────────────────────────────────────────────────────────────


async def _group(db: AsyncSession) -> tuple[DHCPServerGroup, DHCPServer]:
    grp = DHCPServerGroup(name=f"g-{uuid.uuid4().hex[:6]}", mode="standalone")
    db.add(grp)
    await db.flush()
    srv = DHCPServer(
        name=f"s-{uuid.uuid4().hex[:6]}",
        driver="kea",
        host="192.0.2.10",
        server_group_id=grp.id,
    )
    db.add(srv)
    await db.flush()
    return grp, srv


async def _subnet(db: AsyncSession, cidr: str, block_cidr: str | None = None) -> Subnet:
    space = IPSpace(name=f"sp-{uuid.uuid4().hex[:8]}", description="")
    db.add(space)
    await db.flush()
    block = IPBlock(
        space_id=space.id,
        network=block_cidr or ("2001:db8::/32" if ":" in cidr else "10.0.0.0/8"),
        name="b",
    )
    db.add(block)
    await db.flush()
    subnet = Subnet(space_id=space.id, block_id=block.id, network=cidr, name="s", total_ips=254)
    db.add(subnet)
    await db.flush()
    return subnet


async def _scope(db: AsyncSession, grp: DHCPServerGroup, subnet: Subnet, **kw: Any) -> DHCPScope:
    kw.setdefault("address_family", "ipv6" if ":" in str(subnet.network) else "ipv4")
    scope = DHCPScope(group_id=grp.id, subnet_id=subnet.id, **kw)
    db.add(scope)
    await db.flush()
    return scope


async def _sent(db: AsyncSession, srv: DHCPServer) -> dict[str, dict[str, Any]]:
    """The wire scopes the server is served, by CIDR."""
    # Read every row again: the API wrote them in another session. The server's
    # id is taken from its identity, which an expired object still has.
    db.expire_all()
    server = await db.get(DHCPServer, sa_inspect(srv).identity[0])
    assert server is not None
    body = wire_bundle(await build_config_bundle(db, server))
    return {s["subnet_cidr"]: s for s in body["scopes"]}


def _kea_id(wire: dict[str, Any]) -> int:
    """The id the agent puts in Kea's config for this wire scope."""
    render = _agent_render()
    fn = render._scope_to_subnet6 if wire["address_family"] == "ipv6" else render._scope_to_subnet
    return fn(wire)["id"]


async def _stored(db: AsyncSession, scope_id: uuid.UUID) -> int | None:
    return (
        await db.execute(
            select(DHCPScope.kea_subnet_id)
            .where(DHCPScope.id == scope_id)
            .execution_options(include_deleted=True)
        )
    ).scalar_one()


async def _auth(db: AsyncSession) -> dict[str, str]:
    return {"Authorization": f"Bearer {await _superadmin_token(db)}"}


# ── the upgrade ────────────────────────────────────────────────────────────


def test_the_migration_is_on_the_single_head() -> None:
    script = ScriptDirectory(str(_MIGRATION.parents[1]))
    assert len(script.get_heads()) == 1
    assert _migration().revision in {
        r.revision for r in script.iterate_revisions(script.get_heads()[0], "base")
    }


@pytest.mark.asyncio
async def test_upgrade_fills_the_number_the_agent_makes_today(
    db_session: AsyncSession,
) -> None:
    """No id changes on the day of the upgrade, either family, Trash included."""
    grp, srv = await _group(db_session)
    cidrs = [f"10.20.{n}.0/24" for n in range(40)]
    cidrs += ["10.30.0.0/16", "10.40.0.128/25", "10.41.0.4/30"]
    cidrs += [f"2001:db8:{n:x}::/64" for n in range(20)]
    cidrs += ["2001:DB8:AAAA:0000::/56", "2001:db8:bbbb:0:1::/80", "fd00::/48"]
    scopes: dict[uuid.UUID, str] = {}
    for cidr in cidrs:
        subnet = await _subnet(db_session, cidr)
        scope = await _scope(db_session, grp, subnet)
        scopes[scope.id] = cidr
    trashed_net = await _subnet(db_session, "10.50.0.0/24")
    trashed = await _scope(db_session, grp, trashed_net)
    trashed.deleted_at = datetime.now(UTC)
    trashed.deletion_batch_id = uuid.uuid4()
    trashed_id = trashed.id
    await db_session.commit()

    # What the agent of the old release computes: from the CIDR alone.
    before = await _sent(db_session, srv)
    render = _agent_render()
    agent_today = {cidr: render._stable_subnet_id(cidr) for cidr in before}
    agent_today_trashed = render._stable_subnet_id("10.50.0.0/24")

    conn = await db_session.connection()
    await conn.run_sync(_run, "downgrade")
    await conn.run_sync(_run, "upgrade")
    await db_session.commit()

    after = await _sent(db_session, srv)
    assert len(after) == len(cidrs)
    assert {cidr: w["kea_subnet_id"] for cidr, w in after.items()} == agent_today
    assert {cidr: _kea_id(w) for cidr, w in after.items()} == agent_today
    assert await _stored(db_session, trashed_id) == agent_today_trashed


@pytest.mark.asyncio
async def test_upgrade_gives_a_shared_number_to_the_active_scope(
    db_session: AsyncSession,
) -> None:
    """One CIDR in two IP spaces, one scope inactive: Kea renders the active one."""
    grp, _ = await _group(db_session)
    old_inactive = await _scope(
        db_session,
        grp,
        await _subnet(db_session, "10.60.0.0/24"),
        is_active=False,
        created_at=datetime.now(UTC) - timedelta(days=30),
    )
    active = await _scope(db_session, grp, await _subnet(db_session, "10.60.0.0/24"))
    trashed = await _scope(
        db_session,
        grp,
        await _subnet(db_session, "10.60.0.0/24"),
        deleted_at=datetime.now(UTC),
    )
    await db_session.commit()

    conn = await db_session.connection()
    await conn.run_sync(_run, "downgrade")
    await conn.run_sync(_run, "upgrade")
    await db_session.commit()

    hashed = _agent_render()._stable_subnet_id("10.60.0.0/24")
    assert await _stored(db_session, active.id) == hashed
    assert await _stored(db_session, old_inactive.id) == hashed + 1
    assert await _stored(db_session, trashed.id) == hashed


# ── the CIDR changes ───────────────────────────────────────────────────────


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("block", "old", "new"),
    [
        ("10.0.0.0/8", "10.6.20.0/24", "10.6.20.0/23"),
        ("2001:db8::/32", "2001:db8:6::/64", "2001:db8:6::/63"),
    ],
)
async def test_resize_keeps_the_id(
    client: AsyncClient, db_session: AsyncSession, block: str, old: str, new: str
) -> None:
    h = await _auth(db_session)
    grp, srv = await _group(db_session)
    # A second member: an HA pair replicates leases by subnet id, so both
    # have to be sent the same one.
    peer = DHCPServer(
        name=f"s-{uuid.uuid4().hex[:6]}", driver="kea", host="192.0.2.11", server_group_id=grp.id
    )
    db_session.add(peer)
    subnet = await _subnet(db_session, old, block)
    await db_session.commit()
    r = await client.post(
        f"/api/v1/dhcp/subnets/{subnet.id}/dhcp-scopes", headers=h, json={"group_id": str(grp.id)}
    )
    assert r.status_code == 201, r.text
    was = _kea_id((await _sent(db_session, srv))[old])
    assert was == _agent_render()._stable_subnet_id(old)

    r = await client.post(
        f"/api/v1/ipam/subnets/{subnet.id}/resize", headers=h, json={"new_cidr": new}
    )
    assert r.status_code == 200, r.text

    for member in (srv, peer):
        assert _kea_id((await _sent(db_session, member))[new]) == was


@pytest.mark.asyncio
async def test_resize_pins_a_row_an_older_release_wrote(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """NULL number (old api pod, older archive): pinned from the old CIDR."""
    h = await _auth(db_session)
    grp, srv = await _group(db_session)
    subnet = await _subnet(db_session, "10.7.20.0/24")
    scope = await _scope(db_session, grp, subnet)
    await db_session.execute(
        update(DHCPScope).where(DHCPScope.id == scope.id).values(kea_subnet_id=None)
    )
    await db_session.commit()

    r = await client.post(
        f"/api/v1/ipam/subnets/{subnet.id}/resize", headers=h, json={"new_cidr": "10.7.20.0/23"}
    )
    assert r.status_code == 200, r.text

    was = _agent_render()._stable_subnet_id("10.7.20.0/24")
    assert await _stored(db_session, scope.id) == was
    assert _kea_id((await _sent(db_session, srv))["10.7.20.0/23"]) == was


@pytest.mark.asyncio
async def test_a_loaded_unnumbered_scope_is_pinned_too(db_session: AsyncSession) -> None:
    """The scope is in the session when its subnet's CIDR changes."""
    grp, _ = await _group(db_session)
    subnet = await _subnet(db_session, "10.17.0.0/24")
    scope = await _scope(db_session, grp, subnet)
    scope.kea_subnet_id = None
    await db_session.flush()

    subnet.network = "10.17.0.0/23"
    await db_session.commit()

    assert scope.kea_subnet_id == kea_subnet_id_for("10.17.0.0/24")


@pytest.mark.asyncio
async def test_merge_keeps_the_surviving_scopes_id(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _auth(db_session)
    grp, srv = await _group(db_session)
    a = await _subnet(db_session, "10.8.0.0/25")
    b = Subnet(
        space_id=a.space_id, block_id=a.block_id, network="10.8.0.128/25", name="b", total_ips=126
    )
    db_session.add(b)
    await db_session.flush()
    scope = await _scope(db_session, grp, a)
    await db_session.commit()
    was = await _stored(db_session, scope.id)

    r = await client.post(
        f"/api/v1/ipam/subnets/{a.id}/merge/commit",
        headers=h,
        json={"sibling_subnet_ids": [str(b.id)], "confirm_cidr": "10.8.0.0/24"},
    )
    assert r.status_code == 200, r.text

    assert _kea_id((await _sent(db_session, srv))["10.8.0.0/24"]) == was


@pytest.mark.asyncio
async def test_split_keeps_the_id_on_the_child_that_takes_the_scope(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _auth(db_session)
    grp, srv = await _group(db_session)
    subnet = await _subnet(db_session, "10.9.0.0/24")
    scope = await _scope(db_session, grp, subnet)
    await db_session.commit()
    was = await _stored(db_session, scope.id)

    r = await client.post(
        f"/api/v1/ipam/subnets/{subnet.id}/split/commit",
        headers=h,
        json={"new_prefix_length": 25, "confirm_cidr": "10.9.0.0/24"},
    )
    assert r.status_code == 200, r.text

    assert _kea_id((await _sent(db_session, srv))["10.9.0.0/25"]) == was


# ── one number per scope of a group ────────────────────────────────────────


@pytest.mark.asyncio
async def test_a_cidr_an_older_scope_was_born_with_gets_another_number(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _auth(db_session)
    grp, srv = await _group(db_session)
    first = await _subnet(db_session, "10.10.0.0/24")
    old = await _scope(db_session, grp, first)
    await db_session.commit()
    r = await client.post(
        f"/api/v1/ipam/subnets/{first.id}/resize", headers=h, json={"new_cidr": "10.10.0.0/23"}
    )
    assert r.status_code == 200, r.text

    # The same CIDR again, in another IP space, inactive until the first moves.
    second = await _scope(
        db_session, grp, await _subnet(db_session, "10.10.0.0/24"), is_active=False
    )
    await db_session.commit()

    assert await _stored(db_session, second.id) == await _stored(db_session, old.id) + 1
    assert await _stored(db_session, old.id) == kea_subnet_id_for("10.10.0.0/24")


@pytest.mark.asyncio
async def test_a_scope_recreated_in_place_of_a_trashed_one_takes_its_number(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """Delete and create again keeps the leases, after a resize too."""
    h = await _auth(db_session)
    grp, srv = await _group(db_session)
    subnet = await _subnet(db_session, "10.11.0.0/24")
    await db_session.commit()
    url = f"/api/v1/dhcp/subnets/{subnet.id}/dhcp-scopes"
    r = await client.post(url, headers=h, json={"group_id": str(grp.id)})
    assert r.status_code == 201, r.text
    first = uuid.UUID(r.json()["id"])
    was = await _stored(db_session, first)
    r = await client.post(
        f"/api/v1/ipam/subnets/{subnet.id}/resize", headers=h, json={"new_cidr": "10.11.0.0/23"}
    )
    assert r.status_code == 200, r.text
    r = await client.delete(f"/api/v1/dhcp/scopes/{first}", headers=h)
    assert r.status_code == 204, r.text

    r = await client.post(url, headers=h, json={"group_id": str(grp.id)})
    assert r.status_code == 201, r.text

    assert await _stored(db_session, uuid.UUID(r.json()["id"])) == was


@pytest.mark.asyncio
async def test_restore_from_trash_keeps_the_number_unless_a_live_scope_holds_it(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _auth(db_session)
    grp, _ = await _group(db_session)
    kept_scope = await _scope(db_session, grp, await _subnet(db_session, "10.12.0.0/24"))
    taken_scope = await _scope(db_session, grp, await _subnet(db_session, "10.13.0.0/24"))
    await db_session.commit()
    ids = [kept_scope.id, taken_scope.id]
    kept, taken = [await _stored(db_session, i) for i in ids]
    for scope_id in ids:
        r = await client.delete(f"/api/v1/dhcp/scopes/{scope_id}", headers=h)
        assert r.status_code == 204, r.text
    # A live scope on the same prefix of another IP space takes the number over.
    heir = await _scope(db_session, grp, await _subnet(db_session, "10.13.0.0/24"), is_active=False)
    await db_session.commit()
    assert await _stored(db_session, heir.id) == taken

    for scope_id in ids:
        r = await client.post(f"/api/v1/admin/trash/dhcp_scope/{scope_id}/restore", headers=h)
        assert r.status_code == 200, r.text

    assert await _stored(db_session, ids[0]) == kept
    assert await _stored(db_session, ids[1]) not in (None, taken, kept)


@pytest.mark.asyncio
async def test_two_writers_cannot_commit_one_number(db_session: AsyncSession) -> None:
    grp, _ = await _group(db_session)
    a = await _scope(db_session, grp, await _subnet(db_session, "10.14.0.0/24"))
    b = await _scope(db_session, grp, await _subnet(db_session, "10.15.0.0/24"))
    with pytest.raises(IntegrityError, match="uq_dhcp_scope_group_kea_subnet_id"):
        await db_session.execute(
            text("UPDATE dhcp_scope SET kea_subnet_id = :n WHERE id = :id"),
            {"n": a.kea_subnet_id, "id": b.id},
        )
    await db_session.rollback()


@pytest.mark.asyncio
async def test_two_new_scopes_in_one_flush_do_not_share_a_number(
    db_session: AsyncSession,
) -> None:
    grp, _ = await _group(db_session)
    first = await _subnet(db_session, "10.16.0.0/24")
    second = await _subnet(db_session, "10.16.0.0/24")
    rows = [DHCPScope(group_id=grp.id, subnet_id=s.id, is_active=False) for s in (first, second)]
    db_session.add_all(rows)
    await db_session.commit()

    assert sorted(r.kea_subnet_id for r in rows) == [
        kea_subnet_id_for("10.16.0.0/24"),
        kea_subnet_id_for("10.16.0.0/24") + 1,
    ]


@pytest.mark.asyncio
async def test_an_unnumbered_scope_never_shares_a_stored_number(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """A NULL row's CIDR hash is one another scope keeps (a split, then an old
    api pod created a scope on the freed CIDR): Kea would refuse the whole
    config, and pinning the hash would fail the unique index."""
    h = await _auth(db_session)
    grp, srv = await _group(db_session)
    number = kea_subnet_id_for("10.7.30.0/24")
    keeper = await _scope(
        db_session, grp, await _subnet(db_session, "10.7.33.0/24"), kea_subnet_id=number
    )
    subnet = await _subnet(db_session, "10.7.30.0/24")
    unset = await _scope(db_session, grp, subnet)
    await db_session.execute(
        update(DHCPScope).where(DHCPScope.id == unset.id).values(kea_subnet_id=None)
    )
    await db_session.commit()
    ids = [keeper.id, unset.id]

    sent = await _sent(db_session, srv)
    assert _kea_id(sent["10.7.33.0/24"]) == number
    given = _kea_id(sent["10.7.30.0/24"])
    assert given != number

    r = await client.post(
        f"/api/v1/ipam/subnets/{subnet.id}/resize", headers=h, json={"new_cidr": "10.7.30.0/23"}
    )
    assert r.status_code == 200, r.text

    assert await _stored(db_session, ids[1]) == given
    assert _kea_id((await _sent(db_session, srv))["10.7.30.0/23"]) == given
