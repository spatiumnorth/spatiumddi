"""Write paths the edit / delete lock (#3361) has to reach beyond the plain
CRUD routes: the alias delete, the Copilot DNSSEC / update-ACL proposals, IPAM
template apply, a DHCP reservation landing on a locked address, the DHCP / DNS
/ address / NetBox importers, a new block adopting a locked child, and the
Windows cutover.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dhcp import DHCPOptionTemplate, DHCPScope, DHCPServerGroup
from app.models.dns import DNSRecord, DNSZone
from app.models.ipam import IPAddress, IPBlock, Subnet
from app.services.ai.operations import get_operation
from tests.test_resource_locks_3361 import _ipam, _lock, _user, _zone_with_record

pytestmark = pytest.mark.asyncio


# ── IPAM alias delete ────────────────────────────────────────────────────


async def test_alias_delete_refuses_a_locked_record(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, _, subnet = await _ipam(db_session)
    _grp, zone, _rec = await _zone_with_record(db_session)
    admin = await _user(db_session)
    ip = IPAddress(subnet_id=subnet.id, address="10.30.0.9", status="allocated", hostname="web")
    db_session.add(ip)
    await db_session.flush()
    alias = DNSRecord(
        zone_id=zone.id,
        name="www2",
        fqdn=f"www2.{zone.name}",
        record_type="CNAME",
        value=f"web.{zone.name}",
        ttl=300,
        ip_address_id=ip.id,
        ip_alias=True,
    )
    db_session.add(alias)
    await db_session.flush()
    ip_id, alias_id = ip.id, alias.id
    await db_session.commit()
    assert (await _lock(client, admin, "dns_record", alias_id, "delete")).status_code == 200

    url = f"/api/v1/ipam/addresses/{ip_id}/aliases/{alias_id}"
    refused = await client.delete(url, headers=admin)
    assert refused.status_code == 423, refused.text
    assert refused.json()["detail"]["code"] == "resource_locked"
    assert await db_session.get(DNSRecord, alias_id) is not None

    unlock = await client.post(
        f"/api/v1/locks/dns_record/{alias_id}/unlock", headers=admin, json={"reason": "done"}
    )
    assert unlock.status_code == 204
    assert (await client.delete(url, headers=admin)).status_code == 204


# ── Copilot DNSSEC / update-ACL proposals ────────────────────────────────


async def test_dnssec_and_update_acl_proposals_refuse_a_locked_zone(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    grp, zone, _rec = await _zone_with_record(db_session)
    admin = await _user(db_session)
    from app.models.auth import User

    su = User(
        username=f"su-{uuid.uuid4().hex[:6]}",
        email=f"{uuid.uuid4().hex[:6]}@example.test",
        display_name="su",
        hashed_password="x",
        is_superadmin=True,
    )
    su.groups = []
    db_session.add(su)
    gid, zid = grp.id, zone.id
    await db_session.commit()
    assert (await _lock(client, admin, "dns_zone", zid)).status_code == 200

    from app.services.ai.operations_writes import (
        SetZoneUpdateAclArgs,
        SignZoneDNSSECArgs,
        UnsignZoneDNSSECArgs,
    )

    cases = [
        ("sign_zone_dnssec", SignZoneDNSSECArgs(group_id=gid, zone_id=zid)),
        ("unsign_zone_dnssec", UnsignZoneDNSSECArgs(group_id=gid, zone_id=zid)),
        (
            "set_zone_update_acl",
            SetZoneUpdateAclArgs(group_id=gid, zone_id=zid, dynamic_update_enabled=True),
        ),
    ]
    for name, args in cases:
        op = get_operation(name)
        assert op is not None
        preview = await op.preview(db_session, su, args)
        assert preview.ok is False and "edit-locked" in preview.detail, (name, preview)
        with pytest.raises(ValueError, match="edit-locked"):
            await op.apply(db_session, su, args)
    zone_now = await db_session.get(DNSZone, zid)
    await db_session.refresh(zone_now)
    assert not zone_now.dnssec_enabled


# ── IPAM templates ───────────────────────────────────────────────────────


async def test_template_apply_stamps_operative_fields_only_on_an_unlocked_row(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, _, subnet = await _ipam(db_session)
    admin = await _user(db_session)
    sid = subnet.id
    await db_session.commit()
    ddns = await client.post(
        "/api/v1/ipam/templates",
        headers=admin,
        json={"name": f"d-{uuid.uuid4().hex[:6]}", "applies_to": "subnet", "ddns_enabled": True},
    )
    assert ddns.status_code in (200, 201), ddns.text
    notes = await client.post(
        "/api/v1/ipam/templates",
        headers=admin,
        json={
            "name": f"t-{uuid.uuid4().hex[:6]}",
            "applies_to": "subnet",
            "tags": {"team": "net"},
        },
    )
    assert notes.status_code in (200, 201), notes.text
    assert (await _lock(client, admin, "subnet", sid)).status_code == 200

    refused = await client.post(
        f"/api/v1/ipam/templates/{ddns.json()['id']}/apply",
        headers=admin,
        json={"subnet_id": str(sid)},
    )
    assert refused.status_code == 423, refused.text
    assert refused.json()["detail"]["code"] == "resource_locked"
    await db_session.refresh(subnet)
    assert subnet.ddns_enabled is False

    # Annotations stay editable under an edit lock: a tags-only template applies.
    ok = await client.post(
        f"/api/v1/ipam/templates/{notes.json()['id']}/apply",
        headers=admin,
        json={"subnet_id": str(sid)},
    )
    assert ok.status_code == 200, ok.text

    # Reapply-all skips the locked subnet and says why instead of rewriting it.
    again = await client.post(
        f"/api/v1/ipam/templates/{ddns.json()['id']}/reapply-all", headers=admin
    )
    assert again.status_code == 200, again.text
    assert again.json()["instances_processed"] == 0
    await db_session.refresh(subnet)
    assert subnet.ddns_enabled is False


# ── DHCP ─────────────────────────────────────────────────────────────────


async def _scope(db: AsyncSession, subnet: Subnet) -> DHCPScope:
    group = DHCPServerGroup(name=f"g-{uuid.uuid4().hex[:6]}")
    db.add(group)
    await db.flush()
    scope = DHCPScope(group_id=group.id, subnet_id=subnet.id, name="sc", address_family="ipv4")
    db.add(scope)
    await db.flush()
    return scope


async def test_option_template_apply_refuses_an_edit_locked_scope(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, _, subnet = await _ipam(db_session)
    scope = await _scope(db_session, subnet)
    admin = await _user(db_session)
    tpl = DHCPOptionTemplate(
        group_id=scope.group_id, name="t", options={"routers": "10.30.0.1"}, address_family="ipv4"
    )
    db_session.add(tpl)
    await db_session.flush()
    scope_id, tpl_id = scope.id, tpl.id
    await db_session.commit()
    assert (await _lock(client, admin, "dhcp_scope", scope_id)).status_code == 200

    url = f"/api/v1/dhcp/scopes/{scope_id}/apply-option-template"
    refused = await client.post(url, headers=admin, json={"template_id": str(tpl_id)})
    assert refused.status_code == 423, refused.text
    await db_session.refresh(scope)
    assert not scope.options


async def test_reservation_cannot_take_over_an_edit_locked_address(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, _, subnet = await _ipam(db_session)
    scope = await _scope(db_session, subnet)
    admin = await _user(db_session)
    ip = IPAddress(subnet_id=subnet.id, address="10.30.0.60", status="allocated", hostname="keep")
    db_session.add(ip)
    await db_session.flush()
    scope_id, ip_id = scope.id, ip.id
    await db_session.commit()
    assert (await _lock(client, admin, "ip_address", ip_id)).status_code == 200

    body = {"ip_address": "10.30.0.60", "mac_address": "aa:bb:cc:dd:ee:60", "hostname": "res"}
    refused = await client.post(f"/api/v1/dhcp/scopes/{scope_id}/statics", headers=admin, json=body)
    assert refused.status_code == 423, refused.text
    assert refused.json()["detail"]["resource_type"] == "ip_address"
    await db_session.refresh(ip)
    assert ip.hostname == "keep" and ip.status == "allocated"

    # The same refusal from a Copilot / portal proposal, preview and apply.
    from app.models.auth import User
    from app.services.ai.operations import CreateDHCPStaticArgs

    su = User(
        username=f"su-{uuid.uuid4().hex[:6]}",
        email=f"{uuid.uuid4().hex[:6]}@example.test",
        display_name="su",
        hashed_password="x",
        is_superadmin=True,
    )
    su.groups = []
    db_session.add(su)
    await db_session.commit()
    op = get_operation("create_dhcp_static")
    assert op is not None
    args = CreateDHCPStaticArgs(
        scope_id=str(scope_id), ip_address="10.30.0.60", mac_address="aa:bb:cc:dd:ee:61"
    )
    preview = await op.preview(db_session, su, args)
    assert preview.ok is False and "edit-locked" in preview.detail
    with pytest.raises(HTTPException) as exc:
        await op.apply(db_session, su, args)
    assert exc.value.status_code == 423
    await db_session.rollback()

    # A delete lock leaves the address editable, so the reservation may take it.
    assert (
        await client.post(
            f"/api/v1/locks/ip_address/{ip_id}/unlock", headers=admin, json={"reason": "x"}
        )
    ).status_code == 204
    assert (await _lock(client, admin, "ip_address", ip_id, "delete")).status_code == 200
    ok = await client.post(f"/api/v1/dhcp/scopes/{scope_id}/statics", headers=admin, json=body)
    assert ok.status_code == 201, ok.text


_KEA = b"""
{"Dhcp4": {"subnet4": [{"subnet": "10.30.0.0/24",
  "pools": [{"pool": "10.30.0.100 - 10.30.0.150"}]}]}}
"""


async def test_dhcp_import_overwrite_leaves_a_locked_scope(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, _, subnet = await _ipam(db_session)
    scope = await _scope(db_session, subnet)
    admin = await _user(db_session)
    scope_id, group_id = scope.id, scope.group_id
    await db_session.commit()
    assert (await _lock(client, admin, "dhcp_scope", scope_id, "delete")).status_code == 200

    preview = await client.post(
        "/api/v1/dhcp/import/kea/preview",
        headers=admin,
        files={"file": ("kea.conf", _KEA, "application/json")},
        data={"target_group_id": str(group_id)},
    )
    assert preview.status_code == 200, preview.text
    commit = await client.post(
        "/api/v1/dhcp/import/kea/commit",
        headers=admin,
        json={
            "target_group_id": str(group_id),
            "plan": preview.json(),
            "conflict_actions": {"10.30.0.0/24": {"action": "overwrite"}},
        },
    )
    assert commit.status_code == 200, commit.text
    body = commit.json()
    assert body["total_scopes_overwrote"] == 0
    result = body["results"][0] if "results" in body else body["scopes"][0]
    assert result["action_taken"] == "failed" and "delete-locked" in result["error"]
    live = await db_session.get(DHCPScope, scope_id)
    assert live is not None and live.deleted_at is None and live.import_source is None


# ── DNS zone import ──────────────────────────────────────────────────────


async def test_dns_import_overwrite_leaves_a_zone_holding_a_locked_record(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    grp, zone, rec = await _zone_with_record(db_session)
    admin = await _user(db_session)
    gid, zid, rid, zname = grp.id, zone.id, rec.id, zone.name
    await db_session.commit()
    assert (await _lock(client, admin, "dns_record", rid, "delete")).status_code == 200

    from app.services.dns_import.canonical import ImportedSOA, ImportedZone, ImportPreview

    plan = ImportPreview(
        source="bind9",
        zones=[
            ImportedZone(
                name=zname,
                zone_type="primary",
                kind="forward",
                soa=ImportedSOA(
                    "ns1.example.", "admin.example.", 1, 3600, 1800, 1209600, 3600, 3600
                ),
                records=[],
            )
        ],
        conflicts=[],
        warnings=[],
        total_records=0,
        record_type_histogram={},
    )
    from dataclasses import asdict

    resp = await client.post(
        "/api/v1/dns/import/bind9/commit",
        headers=admin,
        json={
            "target_group_id": str(gid),
            "plan": asdict(plan),
            "conflict_actions": {zname: {"action": "overwrite"}},
        },
    )
    assert resp.status_code == 200, resp.text
    zres = resp.json()["zones"][0]
    assert zres["action_taken"] == "failed" and "locked" in zres["error"]
    assert await db_session.get(DNSRecord, rid) is not None
    assert await db_session.get(DNSZone, zid) is not None


# ── IPAM address CSV import ──────────────────────────────────────────────


async def test_address_csv_overwrite_leaves_a_locked_address(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, _, subnet = await _ipam(db_session)
    admin = await _user(db_session)
    locked = IPAddress(subnet_id=subnet.id, address="10.30.0.70", status="allocated", hostname="a")
    free = IPAddress(subnet_id=subnet.id, address="10.30.0.71", status="allocated", hostname="b")
    db_session.add_all([locked, free])
    await db_session.flush()
    sid, lid, fid = subnet.id, locked.id, free.id
    await db_session.commit()
    assert (await _lock(client, admin, "ip_address", lid)).status_code == 200

    resp = await client.post(
        "/api/v1/ipam/import/addresses/commit",
        headers=admin,
        files={
            "file": (
                "a.csv",
                b"address,hostname,status\n10.30.0.70,renamed,reserved\n10.30.0.71,renamed,reserved\n",
                "text/csv",
            )
        },
        data={"subnet_id": str(sid), "strategy": "overwrite"},
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["updated"] == 1
    assert [r["resource_id"] for r in body["locked"]] == [str(lid)]
    row = await db_session.get(IPAddress, lid)
    await db_session.refresh(row)
    assert row.hostname == "a" and row.status == "allocated"
    other = await db_session.get(IPAddress, fid)
    await db_session.refresh(other)
    assert other.hostname == "renamed"


# ── NetBox import ────────────────────────────────────────────────────────


async def test_netbox_address_overwrite_skips_a_locked_address(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    space, _block, subnet = await _ipam(db_session)
    admin = await _user(db_session)
    ip = IPAddress(subnet_id=subnet.id, address="10.30.0.80", status="allocated", hostname="keep")
    db_session.add(ip)
    await db_session.flush()
    space_id, ip_id = space.id, ip.id
    await db_session.commit()
    assert (await _lock(client, admin, "ip_address", ip_id)).status_code == 200

    from app.services.netbox_import.canonical import ImportedAddress
    from app.services.netbox_import.commit import _Actor, _commit_address

    imported = ImportedAddress(address="10.30.0.80", status="reserved", hostname="changed")
    actor = _Actor(id=uuid.uuid4(), display_name="x", auth_source="local")
    result = await _commit_address(
        db_session,
        imported,
        action="overwrite",
        actor=actor,
        now=datetime.now(UTC),
        space_id=space_id,
    )
    assert result.action_taken == "skipped" and "Locked" in (result.error or "")
    row = await db_session.get(IPAddress, ip_id)
    await db_session.refresh(row)
    assert row.hostname == "keep" and row.status == "allocated"


# ── A new block adopting a locked child ──────────────────────────────────


async def test_new_block_does_not_adopt_an_edit_locked_subnet(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    space, block, subnet = await _ipam(db_session)
    admin = await _user(db_session)
    space_id, block_id, sid = space.id, block.id, subnet.id
    await db_session.commit()
    assert (await _lock(client, admin, "subnet", sid)).status_code == 200

    body = {
        "space_id": str(space_id),
        "parent_block_id": str(block_id),
        "network": "10.30.0.0/16",
        "name": "adopter",
    }
    refused = await client.post("/api/v1/ipam/blocks", headers=admin, json=body)
    assert refused.status_code == 423, refused.text
    assert refused.json()["detail"]["resource_type"] == "subnet"
    db_session.expire_all()
    assert (await db_session.get(Subnet, sid)).block_id == block_id
    made = (
        (await db_session.execute(select(IPBlock).where(IPBlock.name == "adopter"))).scalars().all()
    )
    assert made == []

    # A delete lock leaves the subnet movable, so the block adopts it.
    assert (
        await client.post(f"/api/v1/locks/subnet/{sid}/unlock", headers=admin, json={"reason": "x"})
    ).status_code == 204
    assert (await _lock(client, admin, "subnet", sid, "delete")).status_code == 200
    ok = await client.post("/api/v1/ipam/blocks", headers=admin, json=body)
    assert ok.status_code == 201, ok.text


# ── Windows cutover ──────────────────────────────────────────────────────


async def test_cutover_refuses_an_edit_locked_scope_and_zone(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, _, subnet = await _ipam(db_session)
    scope = await _scope(db_session, subnet)
    scope.is_active = False  # a managed scope is inactive until the cutover activates it
    _grp, zone, rec = await _zone_with_record(db_session)
    admin = await _user(db_session)
    scope_id, zid, rid = scope.id, zone.id, rec.id
    await db_session.commit()
    assert (await _lock(client, admin, "dhcp_scope", scope_id)).status_code == 200
    assert (await _lock(client, admin, "dns_record", rid)).status_code == 200

    from app.services.cutover import preflight, switch

    item = SimpleNamespace(
        scope_id=scope_id, source_ref="10.30.0.0", ttl_snapshot=None, stage="parity_checked"
    )
    with pytest.raises(HTTPException) as exc:
        await switch._cutover_dhcp(  # noqa: SLF001
            db_session,
            plan=SimpleNamespace(),  # type: ignore[arg-type]
            item=item,  # type: ignore[arg-type]
            current_user=SimpleNamespace(),  # type: ignore[arg-type]
            acknowledged=[],
        )
    assert exc.value.status_code == 423

    zone_row = await db_session.get(DNSZone, zid)
    with pytest.raises(HTTPException) as exc2:
        await preflight.apply_ttl_preflight(
            db_session,
            zone=zone_row,  # type: ignore[arg-type]
            item=item,  # type: ignore[arg-type]
            target_ttl=60,
        )
    assert exc2.value.status_code == 423
    assert item.ttl_snapshot is None
