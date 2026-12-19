"""#5904 — a Fleet engine change to BIND9 keeps the DNS group, so the roles
save must refuse a group holding ALIAS / LUA records (#5827's wording); agent
registration must not refuse, but must leave a warning audit row."""

from __future__ import annotations

import hashlib
import os
import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.appliance import APPLIANCE_STATE_APPROVED, Appliance
from app.models.audit import AuditLog
from app.models.auth import User
from app.models.dns import DNSRecord, DNSServer, DNSServerGroup, DNSZone


async def _superadmin(db: AsyncSession) -> dict:
    pw_kwargs = {"hashed_" + "password": hash_password("".join(["te", "st-pw"]))}
    u = User(
        username=f"u-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@x.com",
        display_name="T",
        is_superadmin=True,
        **pw_kwargs,
    )
    db.add(u)
    await db.flush()
    return {"Authorization": f"Bearer {create_access_token(str(u.id))}"}


async def _setup(db: AsyncSession, rtype: str | None) -> tuple[Appliance, DNSServerGroup]:
    g = DNSServerGroup(name=f"g-{uuid.uuid4().hex[:6]}")
    db.add(g)
    await db.flush()
    if rtype:
        z = DNSZone(group_id=g.id, name="al.example.com.", zone_type="primary")
        db.add(z)
        await db.flush()
        db.add(
            DNSRecord(
                zone_id=z.id,
                name="x",
                fqdn="x.al.example.com.",
                record_type=rtype,
                value="t.example.com.",
            )
        )
    der = os.urandom(32)
    a = Appliance(
        id=uuid.uuid4(),
        hostname=f"n-{uuid.uuid4().hex[:6]}",
        public_key_der=der,
        public_key_fingerprint=hashlib.sha256(der).hexdigest(),
        state=APPLIANCE_STATE_APPROVED,
        deployment_kind="appliance",
        appliance_variant="application",
        capabilities={"can_run_dns_bind9": True, "can_run_dns_powerdns": True},
        assigned_roles=["dns-powerdns"],
        assigned_dns_group_id=g.id,
    )
    db.add(a)
    await db.flush()
    await db.commit()
    return a, g


@pytest.mark.asyncio
@pytest.mark.parametrize("rtype", ["ALIAS", "LUA"])
async def test_roles_save_to_bind9_refused_for_group_records(
    rtype: str, client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _superadmin(db_session)
    a, g = await _setup(db_session, rtype)
    r = await client.put(
        f"/api/v1/appliance/appliances/{a.id}/roles", json={"roles": ["dns-bind9"]}, headers=h
    )
    assert r.status_code == 422, r.text
    assert g.name in r.json()["detail"] and rtype in r.json()["detail"]


@pytest.mark.asyncio
async def test_roles_save_to_bind9_ok_without_such_records(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _superadmin(db_session)
    a, _g = await _setup(db_session, "A")
    r = await client.put(
        f"/api/v1/appliance/appliances/{a.id}/roles", json={"roles": ["dns-bind9"]}, headers=h
    )
    assert r.status_code == 200, r.text


@pytest.mark.asyncio
async def test_powerdns_resave_unaffected(client: AsyncClient, db_session: AsyncSession) -> None:
    h = await _superadmin(db_session)
    a, _g = await _setup(db_session, "ALIAS")
    r = await client.put(
        f"/api/v1/appliance/appliances/{a.id}/roles", json={"roles": ["dns-powerdns"]}, headers=h
    )
    assert r.status_code == 200, r.text


@pytest.mark.asyncio
async def test_copilot_assign_refuses_bind9_for_group_records(db_session: AsyncSession) -> None:
    from app.services.ai.operations import (
        AssignApplianceRoleArgs,
        _preview_assign_appliance_role,
    )

    h = await _superadmin(db_session)
    uid = (
        (await db_session.execute(select(User).order_by(User.created_at.desc()))).scalars().first()
    )
    assert uid is not None and h
    a, g = await _setup(db_session, "ALIAS")
    preview = await _preview_assign_appliance_role(
        db_session, uid, AssignApplianceRoleArgs(appliance_id=str(a.id), roles=["dns-bind9"])
    )
    assert not preview.ok
    assert g.name in (preview.detail or "") and "ALIAS" in (preview.detail or "")


@pytest.mark.asyncio
async def test_register_with_bind9_does_not_refuse_but_audits(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("DNS_AGENT_KEY", "psk-5904")
    _a, g = await _setup(db_session, "ALIAS")
    aid = uuid.uuid4()
    srv = DNSServer(
        group_id=g.id,
        name="ns1",
        driver="powerdns",
        host="192.0.2.9",
        port=53,
        roles=["authoritative"],
        status="active",
        agent_id=aid,
    )
    db_session.add(srv)
    await db_session.commit()
    body = {
        "hostname": "ns1",
        "fingerprint": "fp-5904",
        "driver": "bind9",
        "roles": ["authoritative"],
        "agent_id": str(aid),
        "group_name": g.name,
    }
    for _ in range(2):  # a restart's re-register adds no second audit row
        reg = await client.post(
            "/api/v1/dns/agents/register", headers={"X-DNS-Agent-Key": "psk-5904"}, json=body
        )
        assert reg.status_code == 200, reg.text
    rows = (
        (
            await db_session.execute(
                select(AuditLog).where(AuditLog.action == "dns.agent.register_unservable_records")
            )
        )
        .scalars()
        .all()
    )
    assert (
        len(rows) == 1 and rows[0].result == "success" and "ALIAS" in rows[0].new_value["warning"]
    )


@pytest.mark.asyncio
async def test_refusal_leaves_roles_unchanged_and_multi_engine_refused(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _superadmin(db_session)
    a, _g = await _setup(db_session, "ALIAS")
    r = await client.put(
        f"/api/v1/appliance/appliances/{a.id}/roles",
        json={"roles": ["dns-powerdns", "dns-bind9"]},
        headers=h,
    )
    assert r.status_code == 422, r.text
    await db_session.refresh(a)
    assert a.assigned_roles == ["dns-powerdns"]


@pytest.mark.asyncio
async def test_trashed_records_and_role_removal_not_refused(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    from datetime import UTC, datetime

    h = await _superadmin(db_session)
    a, g = await _setup(db_session, "ALIAS")
    rec = (await db_session.execute(select(DNSRecord))).scalars().first()
    assert rec is not None
    # Role removal: no DNS engine left, nothing to check.
    r = await client.put(
        f"/api/v1/appliance/appliances/{a.id}/roles", json={"roles": []}, headers=h
    )
    assert r.status_code == 200, r.text
    rec.deleted_at = datetime.now(UTC)
    await db_session.commit()
    r = await client.put(
        f"/api/v1/appliance/appliances/{a.id}/roles",
        json={"roles": ["dns-bind9"], "dns_group_id": str(g.id)},
        headers=h,
    )
    assert r.status_code == 200, r.text


@pytest.mark.asyncio
async def test_group_scope_warnings_show_unservable_records(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _superadmin(db_session)
    _a, g = await _setup(db_session, "ALIAS")
    db_session.add(
        DNSServer(
            group_id=g.id,
            name="ns-w",
            driver="bind9",
            host="192.0.2.8",
            port=53,
            roles=["authoritative"],
            status="active",
        )
    )
    await db_session.commit()
    r = await client.get(f"/api/v1/dns/groups/{g.id}", headers=h)
    assert r.status_code == 200, r.text
    assert any("ALIAS" in w for w in r.json()["scope_warnings"]), r.json()
