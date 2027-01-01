"""A zone that is live at a hosted provider is not written into by a file
import or an automatic reverse zone (#7266)."""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dns import DNSRecord, DNSZone
from app.models.ipam import IPBlock, IPSpace, Subnet
from app.services.dns import record_ops
from app.services.dns.reverse_zone import ensure_reverse_zones_for_subnet

from .dns_hosted_stand_ins import ALL_DRIVERS, LIVE, install
from .test_dns_hosted_existing_zone_7080 import ZONE, _empty, _group, _headers, _held, _live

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
    r = await client.post(
        "/api/v1/dns/import/bind9/commit",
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
    from datetime import UTC, datetime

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
