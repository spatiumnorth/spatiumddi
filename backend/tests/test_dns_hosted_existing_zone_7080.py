"""A zone that is already at a hosted provider (#7080 / #7081 / #7114).

* Add Zone never takes a live zone over, and no delete destroys records
  SpatiumDDI does not have.
* Google: with a private or forwarding zone of the same name, the public zone
  is the one worked on.
* A zone brought in with Sync from provider takes changes at once.
"""

from __future__ import annotations

import uuid
from types import SimpleNamespace
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.crypto import encrypt_dict
from app.core.security import create_access_token, hash_password
from app.drivers.dns import get_driver
from app.drivers.dns._cloud_base import CloudDNSConflictError, CloudDNSError
from app.drivers.dns.base import RecordChange, RecordData
from app.models.auth import User
from app.models.dns import DNSRecordOp, DNSServer, DNSServerGroup, DNSZone
from app.services.dns import record_ops
from app.services.dns.zone_purge import purge_trashed_zone

from .dns_hosted_stand_ins import ALL_DRIVERS, CREDS, LIVE, install

ZONE = "example.com."
OURS = [
    RecordData(name="www", record_type="A", value="192.0.2.80"),
    RecordData(name="@", record_type="MX", value="mail.example.net.", priority=10),
]


def _server(driver: str) -> Any:
    return SimpleNamespace(
        id=uuid.uuid4(),
        name="hosted",
        driver=driver,
        credentials_encrypted=encrypt_dict(CREDS[driver]),
    )


def _zone_row() -> Any:
    return SimpleNamespace(id=uuid.uuid4(), name=ZONE)


async def _zone_change(driver: str, op: str, **kwargs: Any) -> bool:
    return await get_driver(driver).apply_zone_change(_server(driver), _zone_row(), op, **kwargs)


def _live(world: Any, driver: str) -> None:
    """A live zone at the provider, holding records."""
    if driver == "google_dns":
        zone = world.add_zone("example-com", ZONE)
        zone.record("www", "A", "192.0.2.80").record("@", "MX", "10 mail.example.net.")
    else:
        world.add_zone(ZONE, LIVE)


def _empty(world: Any, driver: str) -> None:
    if driver == "google_dns":
        world.add_zone("example-com", ZONE).record("@", "NS", "ns.google.invalid.")
    else:
        world.add_zone(ZONE)


def _held(world: Any, driver: str) -> Any:
    if driver == "google_dns":
        return [(z.name, z.values()) for z in world.zones]
    return world.names(ZONE) if ZONE.rstrip(".") in world.zones else None


# ── Driver level ────────────────────────────────────────────────────────


@pytest.mark.parametrize("driver", ALL_DRIVERS)
async def test_create_refuses_a_live_zone(monkeypatch: pytest.MonkeyPatch, driver: str) -> None:
    world = install(monkeypatch, driver)
    _live(world, driver)
    before = _held(world, driver)
    with pytest.raises(CloudDNSConflictError, match="Import existing zones"):
        await _zone_change(driver, "create")
    assert _held(world, driver) == before


@pytest.mark.parametrize("driver", ALL_DRIVERS)
async def test_create_takes_an_empty_zone(monkeypatch: pytest.MonkeyPatch, driver: str) -> None:
    world = install(monkeypatch, driver)
    _empty(world, driver)
    assert await _zone_change(driver, "create") is False


@pytest.mark.parametrize("driver", ALL_DRIVERS)
async def test_create_through_a_move_takes_our_own_zone(
    monkeypatch: pytest.MonkeyPatch, driver: str
) -> None:
    world = install(monkeypatch, driver)
    _live(world, driver)
    assert await _zone_change(driver, "create", adopt_existing=True) is False


@pytest.mark.parametrize("driver", ALL_DRIVERS)
async def test_create_and_delete_of_a_new_zone(
    monkeypatch: pytest.MonkeyPatch, driver: str
) -> None:
    """Control: a zone SpatiumDDI makes is created and can be deleted again,
    and deleting a zone that is gone is done."""
    world = install(monkeypatch, driver)
    assert await _zone_change(driver, "create") is True
    await _zone_change(driver, "delete", managed_records=[])
    assert not _held(world, driver)
    await _zone_change(driver, "delete", managed_records=[])


@pytest.mark.parametrize("driver", ALL_DRIVERS)
@pytest.mark.parametrize("managed", [None, [], OURS[:1]])
async def test_delete_never_destroys_records_we_do_not_have(
    monkeypatch: pytest.MonkeyPatch, driver: str, managed: list[RecordData] | None
) -> None:
    world = install(monkeypatch, driver)
    _live(world, driver)
    if driver == "google_dns":
        # Google empties our records first, then refuses the rest itself.
        def _refuse_populated() -> None:
            from google.api_core.exceptions import FailedPrecondition

            raise FailedPrecondition("containerNotEmpty")

        world.zones[0].delete = _refuse_populated
    with pytest.raises(CloudDNSError):
        await _zone_change(driver, "delete", managed_records=managed)
    assert _held(world, driver)


@pytest.mark.parametrize("driver", ALL_DRIVERS)
async def test_delete_of_a_zone_holding_only_our_records(
    monkeypatch: pytest.MonkeyPatch, driver: str
) -> None:
    """Control: an imported zone is deleted as before."""
    world = install(monkeypatch, driver)
    _live(world, driver)
    await _zone_change(driver, "delete", managed_records=OURS)
    assert not _held(world, driver)


async def test_azure_alias_record_set_is_not_an_empty_zone(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    world = install(monkeypatch, "azure_dns")
    world.add_zone(ZONE, [("www", "A", "alias", None)])
    with pytest.raises(CloudDNSConflictError):
        await _zone_change("azure_dns", "create")
    with pytest.raises(CloudDNSError):
        await _zone_change("azure_dns", "delete", managed_records=OURS)
    assert "example.com" in world.zones


# ── Google: public, private and forwarding zones of one name (#7081) ────


def _split_horizon(monkeypatch: pytest.MonkeyPatch, kind: str, private_first: bool) -> Any:
    cloud = install(monkeypatch, "google_dns")
    props: dict[str, Any] = {"visibility": "private"}
    if kind == "forwarding":
        props["forwardingConfig"] = {"targetNameServers": [{"ipv4Address": "10.0.0.53"}]}
    other = cloud.add_zone("corp-internal", ZONE, **props)
    if kind == "private":
        other.record("db", "A", "10.0.0.6")
    public = cloud.add_zone("example-com", ZONE, visibility="public")
    if not private_first:
        cloud.zones.reverse()
    return cloud, public, other


@pytest.mark.parametrize("kind", ["private", "forwarding"])
@pytest.mark.parametrize("private_first", [True, False])
async def test_google_writes_and_deletes_the_public_zone(
    monkeypatch: pytest.MonkeyPatch, kind: str, private_first: bool
) -> None:
    cloud, public, other = _split_horizon(monkeypatch, kind, private_first)
    before = other.values()
    drv = get_driver("google_dns")
    server = _server("google_dns")
    www = RecordData(name="www", record_type="A", value="192.0.2.10", ttl=300)
    await drv.apply_record_change(
        server, RecordChange(op="create", zone_name=ZONE, record=www, target_serial=1)
    )
    assert ("www.example.com.", "A", "192.0.2.10") in public.values()
    assert other.values() == before
    listed = await drv.pull_zones_from_server(server)
    assert [(z["name"], z["zone_id"]) for z in listed] == [(ZONE, "example-com")]
    await _zone_change("google_dns", "delete", managed_records=[www])
    assert cloud.zones == [other]
    assert other.values() == before
    # And again, now that ours is gone: the other one is not taken for it.
    await _zone_change("google_dns", "delete", managed_records=[www])
    assert cloud.zones == [other]
    assert other.values() == before


@pytest.mark.parametrize("kind", ["private", "forwarding"])
async def test_google_makes_a_public_zone_beside_a_private_one_of_that_id(
    monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    cloud = install(monkeypatch, "google_dns")
    props: dict[str, Any] = {"visibility": "private"}
    if kind == "forwarding":
        props["forwardingConfig"] = {}
    cloud.add_zone("example-com", ZONE, **props)
    assert await _zone_change("google_dns", "create") is True
    chosen = await get_driver("google_dns")._resolve_zone(cloud, ZONE)
    assert chosen.name == "example-com-public"


# ── Through the API ─────────────────────────────────────────────────────


async def _headers(db: AsyncSession) -> dict[str, str]:
    user = User(
        username=f"z7080-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.test",
        display_name="z7080",
        hashed_password=hash_password("password123"),
        is_superadmin=True,
    )
    db.add(user)
    await db.flush()
    await db.commit()
    return {"Authorization": f"Bearer {create_access_token(str(user.id))}"}


async def _group(db: AsyncSession, driver: str) -> tuple[DNSServerGroup, DNSServer]:
    grp = DNSServerGroup(name=f"g7080-{uuid.uuid4().hex[:6]}")
    db.add(grp)
    await db.flush()
    srv = DNSServer(
        group_id=grp.id,
        name=f"s-{uuid.uuid4().hex[:6]}",
        driver=driver,
        host=driver,
        port=443,
        is_primary=True,
        is_enabled=True,
        credentials_encrypted=encrypt_dict(CREDS[driver]),
    )
    db.add(srv)
    await db.commit()
    return grp, srv


async def _trashed_row(db: AsyncSession, group: DNSServerGroup) -> DNSZone:
    """A zone row as the old Add Zone left it: empty, beside a live zone."""
    zone = DNSZone(group_id=group.id, name=ZONE, zone_type="primary", kind="forward")
    db.add(zone)
    await db.commit()
    return zone


@pytest.mark.parametrize("driver", ["cloudflare", "azure_dns", "digitalocean"])
async def test_add_zone_of_a_live_zone_is_refused(
    db_session: AsyncSession, client: AsyncClient, monkeypatch: pytest.MonkeyPatch, driver: str
) -> None:
    world = install(monkeypatch, driver)
    _live(world, driver)
    h = await _headers(db_session)
    grp, _ = await _group(db_session, driver)
    gid = grp.id
    r = await client.post(f"/api/v1/dns/groups/{grp.id}/zones", headers=h, json={"name": ZONE})
    assert r.status_code == 409, r.text
    assert "Import existing zones" in r.json()["detail"]
    await db_session.rollback()  # the request's session is this one
    zones = await db_session.scalars(select(DNSZone).where(DNSZone.group_id == gid))
    assert zones.all() == []
    assert len(world.zones["example.com"]) == len(LIVE)


@pytest.mark.parametrize("driver", ["cloudflare", "azure_dns"])
async def test_purge_of_an_adopted_zone_leaves_the_live_one(
    db_session: AsyncSession, client: AsyncClient, monkeypatch: pytest.MonkeyPatch, driver: str
) -> None:
    """Zones adopted before the upgrade: neither Delete permanently nor the
    nightly purge destroys what is at the provider, and the row stays."""
    world = install(monkeypatch, driver)
    _live(world, driver)
    h = await _headers(db_session)
    grp, _ = await _group(db_session, driver)
    zone = await _trashed_row(db_session, grp)
    zid = zone.id
    url = f"/api/v1/dns/groups/{grp.id}/zones/{zid}"
    r = await client.delete(url, headers=h)
    assert r.status_code == 204, r.text
    r = await client.delete(f"/api/v1/admin/trash/dns_zone/{zid}", headers=h)
    assert r.status_code == 502, r.text
    assert "does not manage" in r.text
    row = await db_session.scalar(
        select(DNSZone)
        .where(DNSZone.id == zid)
        .execution_options(include_deleted=True, populate_existing=True)
    )
    assert row is not None
    with pytest.raises(Exception, match="does not manage"):
        await purge_trashed_zone(db_session, row)
    await db_session.rollback()
    assert len(world.zones["example.com"]) == len(LIVE)
    # Restore from the Trash still works.
    batch = await db_session.scalar(
        select(DNSZone.deletion_batch_id)
        .where(DNSZone.id == zid)
        .execution_options(include_deleted=True)
    )
    assert batch is not None
    r = await client.post(f"/api/v1/admin/trash/dns_zone/{zid}/restore", headers=h)
    assert r.status_code == 200, r.text
    assert len(world.zones["example.com"]) == len(LIVE)


async def test_move_between_accounts_refuses_the_live_zone_there(
    db_session: AsyncSession, client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    world = install(monkeypatch, "cloudflare")
    h = await _headers(db_session)
    src, _ = await _group(db_session, "cloudflare")
    dst, dst_srv = await _group(db_session, "cloudflare")
    dst_srv.credentials_encrypted = encrypt_dict({"api_token": "other"})
    await db_session.commit()
    zone = await _trashed_row(db_session, src)
    _live(world, "cloudflare")
    r = await client.post(
        f"/api/v1/dns/groups/{src.id}/zones/{zone.id}/move/commit",
        headers=h,
        json={"target_group_id": str(dst.id), "confirmation_zone_name": ZONE},
    )
    assert r.status_code == 409, r.text
    assert len(world.zones["example.com"]) == len(LIVE)


async def _import(client: AsyncClient, h: dict[str, str], grp: Any, srv: Any) -> None:
    pre = await client.post(
        "/api/v1/dns/import/cloud/preview",
        headers=h,
        json={"server_id": str(srv.id), "target_group_id": str(grp.id)},
    )
    assert pre.status_code == 200, pre.text
    res = await client.post(
        "/api/v1/dns/import/cloud/commit",
        headers=h,
        json={"target_group_id": str(grp.id), "plan": pre.json(), "conflict_actions": {}},
    )
    assert res.status_code == 200, res.text


@pytest.mark.parametrize("driver", ["cloudflare", "digitalocean", "linode", "vultr"])
async def test_an_imported_zone_takes_changes(
    db_session: AsyncSession, client: AsyncClient, monkeypatch: pytest.MonkeyPatch, driver: str
) -> None:
    world = install(monkeypatch, driver)
    _live(world, driver)
    h = await _headers(db_session)
    grp, srv = await _group(db_session, driver)
    await _import(client, h, grp, srv)
    zone = await db_session.scalar(select(DNSZone).where(DNSZone.group_id == grp.id))
    assert zone is not None
    # Nothing is owed: the zone was just read from this server.
    assert zone.agentless_create_due_at is None
    url = f"/api/v1/dns/groups/{grp.id}/zones/{zone.id}/records"

    r = await client.post(
        url, headers=h, json={"name": "new", "record_type": "A", "value": "192.0.2.5"}
    )
    assert r.status_code == 201, r.text
    assert ("new", "A", "192.0.2.5") in world.names(ZONE)
    rid = r.json()["id"]
    r = await client.put(f"{url}/{rid}", headers=h, json={"value": "192.0.2.6"})
    assert r.status_code == 200, r.text
    assert ("new", "A", "192.0.2.6") in world.names(ZONE)
    r = await client.delete(f"{url}/{rid}", headers=h)
    assert r.status_code == 204, r.text
    assert not {n for n in world.names(ZONE) if n[0] == "new"}

    # Deleting the zone for good deletes it there: all of it is SpatiumDDI's.
    r = await client.delete(
        f"/api/v1/dns/groups/{grp.id}/zones/{zone.id}?permanent=true", headers=h
    )
    assert r.status_code == 204, r.text
    assert "example.com" not in world.zones


@pytest.mark.parametrize("driver", ["digitalocean", "linode", "vultr", "hetzner"])
async def test_a_zone_left_waiting_is_taken_as_there(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, driver: str
) -> None:
    """A zone imported from the provider before the upgrade: the retry finds
    it, and its changes go out. A zone that was not read from there is left
    alone (#7266)."""
    world = install(monkeypatch, driver)
    _live(world, driver)
    grp, srv = await _group(db_session, driver)
    zone = DNSZone(
        group_id=grp.id, name=ZONE, zone_type="primary", kind="forward", import_source=driver
    )
    db_session.add(zone)
    await db_session.flush()
    await record_ops.provision_zone_at_agentless_servers(db_session, zone)
    await db_session.commit()
    await record_ops._ensure_zone_at_provider(db_session.bind, zone.id)
    await db_session.refresh(zone)
    assert zone.agentless_create_due_at is None, zone.agentless_create_error
    ops = await db_session.scalars(
        select(DNSRecordOp).where(DNSRecordOp.server_id == srv.id, DNSRecordOp.state != "applied")
    )
    assert ops.all() == []
    assert len(world.zones["example.com"]) == len(LIVE)
