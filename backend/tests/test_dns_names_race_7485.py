"""#7485: a name cannot go while another request starts to use it.

A zone, a view, the group's options and an ACL cite an ACL or a TSIG key by
name. Both ends are checked against what is stored ("is it defined?", "is it
still used?"), and two requests at one moment each passed their check before the
other had committed. Every side now takes the group's names lock
(``app.services.lock_order.lock_dns_group_names``) before it reads.

Each test runs real sessions on their own connections. The first request is held
just before its commit until the second is parked on one of its locks or has
finished (``World.behind``). The ``one_after_the_other`` controls pass with and
without the lock.
"""

from __future__ import annotations

import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any

import pytest
from fastapi import HTTPException, Response
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession

from app.api.v1.dns import router as dns
from app.models.auth import User
from app.models.dns import (
    DNSAcl,
    DNSAclEntry,
    DNSServerGroup,
    DNSServerOptions,
    DNSTSIGKey,
    DNSView,
    DNSZone,
)
from app.services import lock_order, soft_delete
from tests.test_dhcp_static_readdress_live_lease import _superadmin_token
from tests.test_ipam_overlap_race_6273 import World, engine, refused

__all__ = ["engine"]  # the fixture, re-used

pytestmark = pytest.mark.asyncio

Writer = Callable[[AsyncSession, User], Awaitable[Any]]


@dataclass
class Ids:
    group: uuid.UUID
    other_group: uuid.UUID
    zone: uuid.UUID
    secondary: uuid.UUID
    office: uuid.UUID
    branch_a: uuid.UUID
    branch_b: uuid.UUID
    key: uuid.UUID
    other_office: uuid.UUID
    other_zone: uuid.UUID


@pytest.fixture
async def world(engine: AsyncEngine, db_session: AsyncSession) -> World:
    await _superadmin_token(db_session)
    await db_session.commit()
    w = World(engine)
    w.user_id = (await db_session.execute(select(User.id).limit(1))).scalar_one()
    await db_session.commit()
    return w


@pytest.fixture
async def ids(db_session: AsyncSession, world: World) -> Ids:
    group = DNSServerGroup(name="names-a")
    other = DNSServerGroup(name="names-b")
    db_session.add_all([group, other])
    await db_session.flush()
    acls = {
        n: DNSAcl(group_id=g.id, name=n)
        for n, g in (("office", group), ("branch-a", group), ("branch-b", group))
    }
    other_office = DNSAcl(group_id=other.id, name="office")
    key = DNSTSIGKey(group_id=group.id, name="xfer", algorithm="hmac-sha256", secret_encrypted=b"x")
    zone = DNSZone(group_id=group.id, name="two.example.com.")
    secondary = DNSZone(
        group_id=group.id,
        name="copy.example.com.",
        zone_type="secondary",
        masters=["192.0.2.1"],
    )
    # In the other group, citing nothing there yet; the move test brings ``zone``.
    other_zone = DNSZone(group_id=other.id, name="other.example.com.")
    db_session.add_all([*acls.values(), other_office, key, zone, secondary, other_zone])
    await db_session.flush()
    db_session.add(DNSAclEntry(acl_id=acls["office"].id, value="192.0.2.0/24"))
    await db_session.commit()
    return Ids(
        group.id,
        other.id,
        zone.id,
        secondary.id,
        acls["office"].id,
        acls["branch-a"].id,
        acls["branch-b"].id,
        key.id,
        other_office.id,
        other_zone.id,
    )


# ── the writers ─────────────────────────────────────────────────────────────


def zone_update(ids: Ids, zone: uuid.UUID | None = None, **fields: Any) -> Writer:
    async def _w(db: AsyncSession, user: User) -> Any:
        return await dns.update_zone(
            ids.group, zone or ids.zone, dns.ZoneUpdate(**fields), db, user
        )

    return _w


def zone_create(ids: Ids, **fields: Any) -> Writer:
    async def _w(db: AsyncSession, user: User) -> Any:
        body = dns.ZoneCreate(name="new.example.com", **fields)
        return await dns.create_zone(ids.group, body, db, user)

    return _w


def view_create(ids: Ids) -> Writer:
    async def _w(db: AsyncSession, user: User) -> Any:
        body = dns.ViewCreate(name="inside", match_clients=["office"])
        return await dns.create_view(ids.group, body, db, user)

    return _w


def options_update(ids: Ids) -> Writer:
    async def _w(db: AsyncSession, user: User) -> Any:
        body = dns.ServerOptionsUpdate(allow_query=["office"])
        return await dns.update_options(ids.group, body, db, user)

    return _w


def acl_rename(group: uuid.UUID, acl: uuid.UUID) -> Writer:
    async def _w(db: AsyncSession, user: User) -> Any:
        return await dns.update_acl(group, acl, dns.AclUpdate(name="office-new"), db, user)

    return _w


def acl_delete(ids: Ids) -> Writer:
    async def _w(db: AsyncSession, user: User) -> Any:
        return await dns.delete_acl(ids.group, ids.office, db, user)

    return _w


def acl_names(ids: Ids, acl: uuid.UUID, other: str) -> Writer:
    async def _w(db: AsyncSession, user: User) -> Any:
        body = dns.AclUpdate(entries=[dns.AclEntryCreate(value=other)])
        return await dns.update_acl(ids.group, acl, body, db, user)

    return _w


def acl_create_naming_office(ids: Ids) -> Writer:
    async def _w(db: AsyncSession, user: User) -> Any:
        body = dns.AclCreate(name="wider", entries=[dns.AclEntryCreate(value="office")])
        return await dns.create_acl(ids.group, body, db, user)

    return _w


def key_rename(ids: Ids) -> Writer:
    async def _w(db: AsyncSession, user: User) -> Any:
        body = dns.TSIGKeyUpdate(name="xfer-new")
        return await dns.update_tsig_key(ids.group, ids.key, body, db, user)

    return _w


def key_delete(ids: Ids) -> Writer:
    async def _w(db: AsyncSession, user: User) -> Any:
        return await dns.delete_tsig_key(ids.group, ids.key, Response(), db, user)

    return _w


def zone_move(ids: Ids) -> Writer:
    """``zone`` (which allows "office") into the other group."""

    async def _w(db: AsyncSession, user: User) -> Any:
        body = dns.ZoneMoveCommitRequest(
            target_group_id=ids.other_group, confirmation_zone_name="two.example.com"
        )
        return await dns.move_zone_commit(ids.group, ids.zone, body, db, user)

    return _w


# ── the pairs ───────────────────────────────────────────────────────────────

PAIRS: dict[str, tuple[Callable[[Ids], Writer], Callable[[Ids], Writer]]] = {
    "rename-zone": (
        lambda i: acl_rename(i.group, i.office),
        lambda i: zone_update(i, allow_query=["office"]),
    ),
    "delete-zone": (acl_delete, lambda i: zone_update(i, allow_transfer=["office"])),
    "delete-zone-create": (acl_delete, lambda i: zone_create(i, allow_query=["office"])),
    "delete-view": (acl_delete, view_create),
    "rename-options": (lambda i: acl_rename(i.group, i.office), options_update),
    "delete-acl-entry": (acl_delete, acl_create_naming_office),
    "circle": (
        lambda i: acl_names(i, i.branch_a, "branch-b"),
        lambda i: acl_names(i, i.branch_b, "branch-a"),
    ),
    "key-rename-zone": (key_rename, lambda i: zone_update(i, allow_transfer=["key xfer"])),
    "key-delete-zone": (key_delete, lambda i: zone_update(i, also_notify=["192.0.2.9 key xfer"])),
    "key-delete-masters": (
        key_delete,
        lambda i: zone_update(
            i,
            zone=i.secondary,
            master_options={"192.0.2.1": {"tsig_key": "xfer"}},
        ),
    ),
}


async def _undefined(db_session: AsyncSession) -> list[str]:
    """Every citation that nothing in its group defines, and any ACL circle."""
    db_session.expire_all()
    out: list[str] = []
    for group in (await db_session.execute(select(DNSServerGroup.id))).scalars().all():
        acls = (
            (await db_session.execute(select(DNSAcl).where(DNSAcl.group_id == group)))
            .scalars()
            .all()
        )
        names = {a.name for a in acls}
        keys = set(
            (await db_session.execute(select(DNSTSIGKey.name).where(DNSTSIGKey.group_id == group)))
            .scalars()
            .all()
        )
        edges: dict[str, list[str]] = {}
        cited: list[str] = []
        for a in acls:
            entries = (
                (
                    await db_session.execute(
                        select(DNSAclEntry.value).where(DNSAclEntry.acl_id == a.id)
                    )
                )
                .scalars()
                .all()
            )
            edges[a.name] = [e for e in entries if e.startswith(("office", "branch"))]
            cited += entries
        for model, fields in (
            (DNSZone, ("allow_query", "allow_transfer", "also_notify")),
            (DNSView, ("match_clients", "match_destinations", "allow_query")),
            (DNSServerOptions, ("allow_query",)),
        ):
            rows = await db_session.execute(select(model).where(model.group_id == group))
            for row in rows.scalars().all():
                for f in fields:
                    cited += getattr(row, f) or []
                for options in (getattr(row, "master_options", None) or {}).values():
                    if options.get("tsig_key"):
                        cited.append(f"key {options['tsig_key']}")
        for el in cited:
            if el.startswith(("office", "branch")) and el not in names:
                out.append(el)
            if "key " in el and el.split("key ", 1)[1].rstrip(".") not in keys:
                out.append(el)
        if any(a in edges.get(b, []) for a, targets in edges.items() for b in targets):
            out.append("circle")
    return out


def _is_refusal(result: Any) -> None:
    assert isinstance(result, HTTPException), repr(result)
    assert result.status_code in (409, 422), result.detail


@pytest.mark.parametrize("name_goes_first", [True, False], ids=["goes-first", "used-first"])
@pytest.mark.parametrize("pair", list(PAIRS))
async def test_at_the_same_moment_the_second_is_refused(
    pair: str, name_goes_first: bool, world: World, ids: Ids, db_session: AsyncSession
) -> None:
    goes, uses = (make(ids) for make in PAIRS[pair])
    first, second = (goes, uses) if name_goes_first else (uses, goes)
    _is_refusal(await world.behind(first, second))
    assert await _undefined(db_session) == []


@pytest.mark.parametrize("pair", list(PAIRS))
async def test_one_after_the_other_the_second_is_refused(
    pair: str, world: World, ids: Ids, db_session: AsyncSession
) -> None:
    goes, uses = (make(ids) for make in PAIRS[pair])
    first = await world.run(uses)
    assert not isinstance(first, BaseException), repr(first)
    _is_refusal(await world.run(goes))
    assert await _undefined(db_session) == []


@pytest.mark.parametrize("rename_first", [True, False], ids=["rename-first", "move-first"])
async def test_a_zone_cannot_move_beside_a_rename_in_its_new_group(
    rename_first: bool, world: World, ids: Ids, db_session: AsyncSession
) -> None:
    allow = await world.run(zone_update(ids, allow_query=["office"]))
    assert not isinstance(allow, BaseException), repr(allow)
    rename = acl_rename(ids.other_group, ids.other_office)
    move = zone_move(ids)
    first, second = (rename, move) if rename_first else (move, rename)
    _is_refusal(await world.behind(first, second))
    assert await _undefined(db_session) == []


async def test_two_zones_may_start_to_use_a_list_together(
    world: World, ids: Ids, db_session: AsyncSession
) -> None:
    """Control: those that only cite share the lock."""
    second = await world.behind(
        zone_update(ids, allow_query=["office"]),
        zone_create(ids, allow_query=["office"]),
    )
    assert not isinstance(second, BaseException), repr(second)
    assert await _undefined(db_session) == []


async def test_a_lock_that_stays_busy_answers_423(
    world: World, ids: Ids, engine: AsyncEngine, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(lock_order, "IPAM_SPACE_LOCK_TIMEOUT", "300ms")
    async with AsyncSession(engine) as holder:
        await lock_order.lock_dns_group_names(holder, [ids.group], exclusive=True)
        refused(await world.run(zone_update(ids, allow_query=["office"])), 423)
        refused(await world.run(acl_delete(ids)), 423)
        # An edit that cites nothing takes no lock.
        ttl = await world.run(zone_update(ids, ttl=600))
        assert not isinstance(ttl, BaseException), repr(ttl)


async def test_a_trash_restore_checks_its_citations_under_the_lock(
    world: World,
    ids: Ids,
    engine: AsyncEngine,
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    zone = await db_session.get(DNSZone, ids.zone)
    assert zone is not None
    batch = await soft_delete.collect_soft_delete_batch(db_session, zone)
    await soft_delete.apply_soft_delete(db_session, batch, None)
    batch_id = batch.batch_id
    await db_session.commit()
    monkeypatch.setattr(lock_order, "IPAM_SPACE_LOCK_TIMEOUT", "300ms")

    async def _restore(db: AsyncSession, user: User) -> Any:
        return await soft_delete.restore_batch(db, batch_id)

    async with AsyncSession(engine) as holder:
        await lock_order.lock_dns_group_names(holder, [ids.group], exclusive=True)
        refused(await world.run(_restore), 423)
        assert (await holder.execute(text("SELECT 1"))).scalar_one() == 1
