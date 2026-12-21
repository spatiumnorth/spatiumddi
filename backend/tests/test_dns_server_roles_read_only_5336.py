"""#5336 — DNS server roles are reported by the agent, so the PUT refuses an edit.

An agent-managed server's roles are overwritten by the agent's next
registration and no config bundle carries them, so an edit was stored and did
nothing. A different value is now a 422 and an unchanged one is accepted (a GET
body can be sent back as it is). Agentless drivers have no agent to report
them, so there the operator's value is kept.
"""

from __future__ import annotations

import uuid

from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.auth import User
from app.models.dns import DNSServer, DNSServerGroup


async def _headers(db: AsyncSession) -> dict[str, str]:
    user = User(
        username=f"rl-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.test",
        display_name="Roles Admin",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    user.groups = []
    db.add(user)
    await db.flush()
    return {"Authorization": f"Bearer {create_access_token(str(user.id))}"}


async def _server(db: AsyncSession, driver: str, roles: list[str]) -> DNSServer:
    grp = DNSServerGroup(name=f"g-{uuid.uuid4().hex[:6]}")
    db.add(grp)
    await db.flush()
    s = DNSServer(
        group_id=grp.id,
        driver=driver,
        host=f"dns-{uuid.uuid4().hex[:6]}",
        name=f"dns-{uuid.uuid4().hex[:6]}",
        roles=roles,
        is_primary=True,
        is_enabled=True,
    )
    db.add(s)
    await db.commit()
    return s


def _url(s: DNSServer) -> str:
    return f"/api/v1/dns/groups/{s.group_id}/servers/{s.id}"


async def test_agent_server_roles_change_refused(client: AsyncClient, db_session: AsyncSession):
    h = await _headers(db_session)
    s = await _server(db_session, "bind9", ["authoritative"])
    r = await client.put(_url(s), json={"roles": ["authoritative", "recursive"]}, headers=h)
    assert r.status_code == 422, r.text
    assert "agent" in r.json()["detail"]
    await db_session.refresh(s)
    assert s.roles == ["authoritative"]


async def test_agent_server_unchanged_roles_accepted(client: AsyncClient, db_session: AsyncSession):
    h = await _headers(db_session)
    s = await _server(db_session, "bind9", ["authoritative", "recursive"])
    r = await client.put(
        _url(s), json={"roles": ["recursive", "authoritative"], "notes": "n"}, headers=h
    )
    assert r.status_code == 200, r.text
    assert r.json()["notes"] == "n"
    assert sorted(r.json()["roles"]) == ["authoritative", "recursive"]


async def test_agentless_server_roles_stay_editable(client: AsyncClient, db_session: AsyncSession):
    h = await _headers(db_session)
    s = await _server(db_session, "windows_dns", [])
    r = await client.put(_url(s), json={"roles": ["authoritative"]}, headers=h)
    assert r.status_code == 200, r.text
    assert r.json()["roles"] == ["authoritative"]


async def test_driver_change_to_agentless_judged_by_new_driver(
    client: AsyncClient, db_session: AsyncSession
):
    # The row is agentless once this PUT lands, so its roles are the
    # operator's to set in the same request.
    h = await _headers(db_session)
    s = await _server(db_session, "bind9", ["authoritative"])
    r = await client.put(
        _url(s),
        json={"driver": "windows_dns", "roles": ["authoritative", "recursive"]},
        headers=h,
    )
    assert r.status_code == 200, r.text
    assert sorted(r.json()["roles"]) == ["authoritative", "recursive"]


async def test_driver_change_to_agent_managed_refuses_new_roles(
    client: AsyncClient, db_session: AsyncSession
):
    h = await _headers(db_session)
    s = await _server(db_session, "windows_dns", ["authoritative"])
    r = await client.put(_url(s), json={"driver": "bind9", "roles": ["recursive"]}, headers=h)
    assert r.status_code == 422, r.text
    assert "AGENT_ROLES" in r.json()["detail"]
    await db_session.refresh(s)
    assert s.driver == "windows_dns"
    assert s.roles == ["authoritative"]
