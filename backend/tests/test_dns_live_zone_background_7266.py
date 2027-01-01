"""A zone that is live at a hosted provider is not written into by a file
import or an automatic reverse zone (#7266)."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dns import DNSRecord, DNSRecordOp, DNSZone
from app.models.ipam import IPBlock, IPSpace, Subnet
from app.models.settings import PlatformSettings
from app.services.dns import record_ops
from app.services.dns.reverse_zone import ensure_reverse_zones_for_subnet
from app.tasks import dns_pull

from .dns_hosted_stand_ins import ALL_DRIVERS, LIVE, install
from .test_dns_hosted_existing_zone_7080 import ZONE, _empty, _group, _headers, _held, _live
from .test_dns_zone_import_needs_read import _headers as _role_headers
from .test_scheduled_tasks_no_open_txn_4808 import _install as _install_tasks

BIND = b"""$ORIGIN example.com.
$TTL 300
@ IN SOA ns1.example.net. admin.example.net. 1 7200 900 1209600 300
@ IN NS ns1.example.net.
www IN A 198.51.100.9
"""


async def _preview(client: AsyncClient, h: dict[str, str], group_id: Any) -> dict[str, Any]:
    import io
    import zipfile

    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as z:
        z.writestr("named.conf", 'zone "example.com" { type master; file "example.com.db"; };\n')
        z.writestr("example.com.db", BIND)
    r = await client.post(
        "/api/v1/dns/import/bind9/preview",
        headers=h,
        data={"target_group_id": str(group_id)},
        files={"file": ("bind.zip", archive.getvalue(), "application/zip")},
    )
    assert r.status_code == 200, r.text
    return r.json()


async def _commit(
    client: AsyncClient, h: dict[str, str], group_id: Any, plan: dict[str, Any], **kw: Any
) -> dict[str, Any]:
    kind = "bind9" if plan["source"] == "bind9" else "cloud"
    r = await client.post(
        f"/api/v1/dns/import/{kind}/commit",
        headers=h,
        json={"target_group_id": str(group_id), "plan": plan, "conflict_actions": {}, **kw},
    )
    assert r.status_code == 200, r.text
    return r.json()


async def _zones(db: AsyncSession, group_id: Any) -> list[DNSZone]:
    return list((await db.scalars(select(DNSZone).where(DNSZone.group_id == group_id))).all())


@pytest.mark.parametrize("driver", ALL_DRIVERS)
async def test_import_of_a_live_zone_is_told_and_refused(
    db_session: AsyncSession, client: AsyncClient, monkeypatch: pytest.MonkeyPatch, driver: str
) -> None:
    world = install(monkeypatch, driver)
    _live(world, driver)
    before = _held(world, driver)
    h = await _headers(db_session)
    grp, srv = await _group(db_session, driver)
    gid = grp.id

    plan = await _preview(client, h, gid)
    why = plan["provider_refusals"]["example.com."]
    assert srv.name in why and "already exists" in why

    done = await _commit(client, h, gid, plan)
    assert done["zones"][0]["action_taken"] == "failed", done
    assert "already exists" in done["zones"][0]["error"]
    assert await _zones(db_session, gid) == []
    assert _held(world, driver) == before


@pytest.mark.parametrize("driver", ["cloudflare", "digitalocean"])
@pytest.mark.parametrize("there", ["nothing", "empty"])
async def test_import_of_a_zone_that_is_not_live_goes_through(
    db_session: AsyncSession,
    client: AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
    driver: str,
    there: str,
) -> None:
    world = install(monkeypatch, driver)
    if there == "empty":
        _empty(world, driver)
    h = await _headers(db_session)
    grp, _ = await _group(db_session, driver)
    gid = grp.id
    plan = await _preview(client, h, gid)
    assert plan["provider_refusals"] == {}
    done = await _commit(client, h, gid, plan)
    assert done["zones"][0]["action_taken"] == "created", done
    assert ("www", "A", "198.51.100.9") in world.names(ZONE)


async def test_a_provider_that_cannot_be_asked_is_not_read_as_not_there(
    db_session: AsyncSession, client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.drivers.dns.cloudflare import CloudflareDNSDriver

    install(monkeypatch, "cloudflare")

    async def _down(*_a: Any, **_kw: Any) -> Any:
        raise RuntimeError("connection refused")

    monkeypatch.setattr(CloudflareDNSDriver, "pull_zones_from_server", _down)
    h = await _headers(db_session)
    grp, _ = await _group(db_session, "cloudflare")
    gid = grp.id
    plan = await _preview(client, h, gid)
    assert "could not check" in plan["provider_refusals"]["example.com."]
    done = await _commit(client, h, gid, plan)
    assert done["zones"][0]["action_taken"] == "failed", done
    assert await _zones(db_session, gid) == []


async def _subnet(db: AsyncSession, group_id: Any) -> Subnet:
    space = IPSpace(name=f"s7266-{uuid.uuid4().hex[:6]}")
    db.add(space)
    await db.flush()
    block = IPBlock(space_id=space.id, network="192.0.2.0/24", name="b")
    db.add(block)
    await db.flush()
    subnet = Subnet(
        space_id=space.id,
        block_id=block.id,
        network="192.0.2.0/24",
        name="n",
        dns_group_ids=[str(group_id)],
        dns_inherit_settings=False,
    )
    db.add(subnet)
    await db.flush()
    return subnet


REVERSE = "2.0.192.in-addr.arpa."
THEIRS = ("1", "PTR", "router.example.net.")


@pytest.mark.parametrize("driver", ["cloudflare", "azure_dns", "linode", "vultr", "hetzner"])
async def test_auto_reverse_zone_leaves_a_live_zone_alone(
    db_session: AsyncSession, client: AsyncClient, monkeypatch: pytest.MonkeyPatch, driver: str
) -> None:
    world = install(monkeypatch, driver)
    world.add_zone(REVERSE, [(*THEIRS, None)])
    h = await _headers(db_session)
    grp, _ = await _group(db_session, driver)
    grp.auto_reverse_zones_at_provider = True  # cloud groups opt in (#1932)
    gid = grp.id
    subnet = await _subnet(db_session, gid)
    await ensure_reverse_zones_for_subnet(db_session, subnet, None)
    await db_session.commit()

    zone = (await _zones(db_session, gid))[0]
    zid = zone.id
    await record_ops._ensure_zone_at_provider(db_session.bind, zid)
    await db_session.refresh(zone)
    assert "nothing was written to it" in (zone.agentless_create_error or "")

    # The address save goes through, its PTR is not sent, and the zone says why.
    r = await client.post(
        f"/api/v1/ipam/subnets/{subnet.id}/addresses",
        headers=h,
        json={"address": "192.0.2.1", "hostname": "gw", "status": "allocated", "dns_zone_id": None},
    )
    assert r.status_code == 201, r.text
    assert world.names(REVERSE) == {THEIRS}
    r = await client.get(f"/api/v1/dns/groups/{gid}/zones/{zid}", headers=h)
    assert "nothing was written to it" in r.json()["provider_create_warning"], r.text


async def test_a_reverse_zone_made_here_before_and_trashed_is_still_ours(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    world = install(monkeypatch, "cloudflare")
    world.add_zone(ZONE, LIVE)
    grp, srv = await _group(db_session, "cloudflare")

    db_session.add(
        DNSZone(
            group_id=grp.id,
            name=ZONE,
            zone_type="primary",
            kind="forward",
            deleted_at=datetime.now(UTC),
            agentless_created_server_ids=[str(srv.id)],
        )
    )
    zone = DNSZone(group_id=grp.id, name=ZONE, zone_type="primary", kind="forward")
    db_session.add(zone)
    await db_session.flush()
    db_session.add(
        DNSRecord(zone_id=zone.id, name="x", fqdn=f"x.{ZONE}", record_type="A", value="192.0.2.1")
    )
    await record_ops.provision_zone_at_agentless_servers(db_session, zone)
    await db_session.commit()
    await record_ops._ensure_zone_at_provider(db_session.bind, zone.id)
    await db_session.refresh(zone)
    assert zone.agentless_create_due_at is None, zone.agentless_create_error


async def _sweep(db: AsyncSession, zone_id: Any) -> None:
    """The zone's create, then every record change that waited, all due now."""
    await db.execute(
        update(DNSRecordOp).where(DNSRecordOp.zone_id == zone_id).values(next_attempt_at=None)
    )
    await db.commit()
    await record_ops._ensure_zone_at_provider(db.bind, zone_id)
    await record_ops.apply_pending_agentless_ops(db)
    await db.commit()


@pytest.mark.parametrize("held", ["paused", "off"])
@pytest.mark.parametrize("driver", ALL_DRIVERS)
async def test_cloud_import_beside_a_held_server_leaves_a_live_zone_alone(
    db_session: AsyncSession,
    client: AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
    driver: str,
    held: str,
) -> None:
    """The zone is read from another account at the same provider, so its source
    says nothing about the copy the held server will find after Resume."""
    world = install(monkeypatch, driver)
    _live(world, driver)
    before = _held(world, driver)
    h = await _headers(db_session)
    grp, srv = await _group(db_session, driver)
    gid = grp.id
    srv.maintenance_mode = held == "paused"
    srv.is_enabled = held != "off"
    await db_session.commit()

    plan = await _preview(client, h, gid)
    plan["source"] = driver
    done = await _commit(client, h, gid, plan)
    assert done["zones"][0]["action_taken"] == "created", done

    await db_session.refresh(srv)
    srv.maintenance_mode = False
    srv.is_enabled = True
    await db_session.commit()
    zone = (await _zones(db_session, gid))[0]
    await _sweep(db_session, zone.id)
    await db_session.refresh(zone)
    assert zone.import_source == driver
    assert "already exists" in (zone.agentless_create_error or "")
    assert _held(world, driver) == before


async def test_cloud_import_beside_a_held_server_is_made_after_resume(
    db_session: AsyncSession, client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    world = install(monkeypatch, "cloudflare")
    h = await _headers(db_session)
    grp, srv = await _group(db_session, "cloudflare")
    gid = grp.id
    srv.maintenance_mode = True
    await db_session.commit()
    plan = await _preview(client, h, gid)
    plan["source"] = "cloudflare"
    await _commit(client, h, gid, plan)
    assert _held(world, "cloudflare") is None
    await db_session.refresh(srv)
    srv.maintenance_mode = False
    await db_session.commit()
    zone = (await _zones(db_session, gid))[0]
    await _sweep(db_session, zone.id)
    await db_session.refresh(zone)
    assert zone.agentless_create_due_at is None, zone.agentless_create_error
    assert _held(world, "cloudflare") is not None


async def _refused_reverse_zone(
    db: AsyncSession, client: AsyncClient, world: Any, driver: str
) -> tuple[dict[str, str], Any, Any]:
    """A reverse zone refused because its name is live, with an address in it."""
    world.add_zone(REVERSE, [(*THEIRS, None)])
    h = await _headers(db)
    grp, _ = await _group(db, driver)
    grp.auto_reverse_zones_at_provider = True
    gid = grp.id
    subnet = await _subnet(db, gid)
    sid = subnet.id
    await ensure_reverse_zones_for_subnet(db, subnet, None)
    await db.commit()
    zid = (await _zones(db, gid))[0].id
    await record_ops._ensure_zone_at_provider(db.bind, zid)
    r = await client.post(
        f"/api/v1/ipam/subnets/{sid}/addresses",
        headers=h,
        json={"address": "192.0.2.1", "hostname": "gw", "status": "allocated", "dns_zone_id": None},
    )
    assert r.status_code == 201, r.text
    return h, gid, zid


async def _scheduled_sync(db: AsyncSession, monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    _install_tasks(monkeypatch, dns_pull)
    db.add(
        PlatformSettings(
            id=1, dns_pull_from_server_enabled=True, dns_pull_from_server_interval_minutes=1
        )
    )
    await db.commit()
    return await dns_pull._run_sync()


@pytest.mark.parametrize("driver", ["cloudflare", "linode", "azure_dns"])
async def test_scheduled_sync_does_not_take_a_refused_zone(
    db_session: AsyncSession, client: AsyncClient, monkeypatch: pytest.MonkeyPatch, driver: str
) -> None:
    world = install(monkeypatch, driver)
    await _refused_reverse_zone(db_session, client, world, driver)
    out = await _scheduled_sync(db_session, monkeypatch)
    assert (out["status"], out["pushed"], out["zones_waiting_for_create"]) == ("ran", 0, 1)
    assert out["errors"] == 0
    assert world.names(REVERSE) == {THEIRS}


async def test_scheduled_sync_goes_on_while_another_server_waits(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The primary has the zone; only its paused neighbour is still owed it."""
    world = install(monkeypatch, "cloudflare")
    _live(world, "cloudflare")
    grp, srv = await _group(db_session, "cloudflare")
    zone = DNSZone(
        group_id=grp.id,
        name=ZONE,
        zone_type="primary",
        kind="forward",
        agentless_created_server_ids=[str(srv.id)],
        agentless_create_due_at=datetime.now(UTC),
    )
    db_session.add(zone)
    await db_session.commit()
    out = await _scheduled_sync(db_session, monkeypatch)
    assert (out["zones_waiting_for_create"], out["errors"]) == (0, 0)
    assert out["imported"] > 0


@pytest.mark.parametrize("driver", ["cloudflare", "linode"])
async def test_the_zones_own_sync_takes_it_over(
    db_session: AsyncSession, client: AsyncClient, monkeypatch: pytest.MonkeyPatch, driver: str
) -> None:
    world = install(monkeypatch, driver)
    h, gid, zid = await _refused_reverse_zone(db_session, client, world, driver)
    url = f"/api/v1/dns/groups/{gid}/zones/{zid}"
    r = await client.post(f"{url}/sync-with-server", headers=h, json={"apply": False})
    assert r.status_code == 200, r.text
    assert (
        "nothing was written"
        in (await client.get(url, headers=h)).json()["provider_create_warning"]
    )
    r = await client.post(f"{url}/sync-with-server", headers=h, json={"apply": True})
    assert r.status_code == 200, r.text
    assert not (await client.get(url, headers=h)).json()["provider_create_warning"]
    db_session.expire_all()
    zone = await db_session.get(DNSZone, zid)
    assert zone is not None and zone.agentless_create_due_at is None


@pytest.mark.parametrize("driver", ["cloudflare", "linode"])
async def test_the_zones_own_sync_takes_over_only_for_who_manages_the_group(
    db_session: AsyncSession, client: AsyncClient, monkeypatch: pytest.MonkeyPatch, driver: str
) -> None:
    world = install(monkeypatch, driver)
    _h, gid, zid = await _refused_reverse_zone(db_session, client, world, driver)
    records = [{"action": a, "resource_type": "dns_record"} for a in ("read", "write")]
    editor = await _role_headers(
        db_session,
        [{"action": "read", "resource_type": t} for t in ("dns_zone", "dns_group")] + records,
    )
    manager = await _role_headers(
        db_session, [{"action": "write", "resource_type": "dns_group"}] + records
    )
    url = f"/api/v1/dns/groups/{gid}/zones/{zid}/sync-with-server"

    r = await client.post(url, headers=editor, json={"apply": True})
    assert r.status_code == 403, r.text
    assert "dns_group" in r.json()["detail"]
    assert world.names(REVERSE) == {THEIRS}
    db_session.expire_all()
    zone = await db_session.get(DNSZone, zid)
    assert zone is not None and zone.agentless_create_error
    r = await client.post(url, headers=editor, json={"apply": False})
    assert r.status_code == 200, r.text

    r = await client.post(url, headers=manager, json={"apply": True})
    assert r.status_code == 200, r.text
    db_session.expire_all()
    zone = await db_session.get(DNSZone, zid)
    assert zone is not None and not zone.agentless_create_error


async def test_a_record_editor_syncs_a_zone_that_only_another_server_still_waits_for(
    db_session: AsyncSession, client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    world = install(monkeypatch, "cloudflare")
    _live(world, "cloudflare")
    grp, srv = await _group(db_session, "cloudflare")
    zone = DNSZone(
        group_id=grp.id,
        name=ZONE,
        zone_type="primary",
        kind="forward",
        agentless_created_server_ids=[str(srv.id)],
        agentless_create_due_at=datetime.now(UTC),
    )
    db_session.add(zone)
    await db_session.commit()
    gid, zid = grp.id, zone.id
    editor = await _role_headers(
        db_session,
        [{"action": "read", "resource_type": t} for t in ("dns_zone", "dns_group")]
        + [{"action": a, "resource_type": "dns_record"} for a in ("read", "write")],
    )
    r = await client.post(
        f"/api/v1/dns/groups/{gid}/zones/{zid}/sync-with-server",
        headers=editor,
        json={"apply": True},
    )
    assert r.status_code == 200, r.text
    assert r.json()["imported"] > 0
    db_session.expire_all()
    row = await db_session.get(DNSZone, zid)
    assert row is not None and row.agentless_create_due_at is not None


@pytest.mark.parametrize("driver", ["cloudflare", "linode", "hetzner", "digitalocean"])
@pytest.mark.parametrize("via", ["permanent", "trash"])
async def test_deleting_a_refused_zone_leaves_the_live_one(
    db_session: AsyncSession,
    client: AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
    driver: str,
    via: str,
) -> None:
    """Also where every record there is one the zone here has: the check for
    records SpatiumDDI does not manage then finds nothing."""
    world = install(monkeypatch, driver)
    h, gid, zid = await _refused_reverse_zone(db_session, client, world, driver)
    # As one an import made: the Trash has a rule of its own for automatic ones.
    await db_session.execute(
        update(DNSZone).where(DNSZone.id == zid).values(is_auto_generated=False)
    )
    label, rtype, value = THEIRS
    db_session.add(
        DNSRecord(
            zone_id=zid,
            name=label,
            fqdn=f"{label}.{REVERSE}",
            record_type=rtype,
            value=value,
            ttl=300,
        )
    )
    await db_session.commit()
    assert world.names(REVERSE) == {THEIRS}
    url = f"/api/v1/dns/groups/{gid}/zones/{zid}"
    if via == "trash":
        assert (await client.delete(url, headers=h)).status_code == 204
    r = await client.delete(
        f"/api/v1/admin/trash/dns_zone/{zid}" if via == "trash" else f"{url}?permanent=true",
        headers=h,
    )
    assert r.status_code == 204, r.text
    assert REVERSE.rstrip(".") in world.zones
    assert world.names(REVERSE) == {THEIRS}
