"""Per-view rebinding protection (#4728).

BIND9's ``deny-answer-addresses`` makes a recursive view refuse answers that
map a name to a private address. These tests assert on the API's answers, what
is stored and audited, and the bundle an agent would render, never on the
validators themselves.
"""

from __future__ import annotations

import uuid
from typing import Any

from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.audit import AuditLog
from app.models.auth import User
from app.models.dns import DNSServer, DNSServerGroup
from app.services.dns.agent_config import build_config_bundle
from app.services.dns.answer_filter import PRIVATE_ANSWER_PRESET


async def _user(db: AsyncSession, *, superadmin: bool) -> dict[str, str]:
    tag = uuid.uuid4().hex[:8]
    user = User(
        username=f"u-{tag}",
        email=f"{tag}@example.com",
        display_name="U",
        hashed_password=hash_password("x"),
        is_superadmin=superadmin,
    )
    db.add(user)
    await db.flush()
    return {"Authorization": f"Bearer {create_access_token(str(user.id))}"}


async def _group(db: AsyncSession, *drivers: str) -> DNSServerGroup:
    group = DNSServerGroup(name=f"g-{uuid.uuid4().hex[:6]}", description="")
    db.add(group)
    await db.flush()
    for i, driver in enumerate(drivers or ("bind9",)):
        db.add(
            DNSServer(group_id=group.id, name=f"ns{i}", driver=driver, host="127.0.0.1", port=53)
        )
    await db.flush()
    return group


async def _post(client: AsyncClient, hdr: dict, gid: Any, name: str, **extra: Any) -> Any:
    return await client.post(
        f"/api/v1/dns/groups/{gid}/views",
        headers=hdr,
        json={"name": name, "match_clients": ["any"], **extra},
    )


async def _views_in_bundle(db: AsyncSession, group_id: Any) -> dict[str, dict[str, Any]]:
    server = (
        (await db.execute(select(DNSServer).where(DNSServer.group_id == group_id)))
        .scalars()
        .first()
    )
    assert server is not None
    bundle = await build_config_bundle(db, server)
    return {v["name"]: v for v in bundle["views"]}


async def test_default_is_off_and_ships_nothing(client: AsyncClient, db_session: AsyncSession):
    hdr = await _user(db_session, superadmin=True)
    group = await _group(db_session)
    body = (await _post(client, hdr, group.id, "guest")).json()
    assert body["deny_answer_private"] is False
    assert body["deny_answer_ranges"] is None
    assert body["deny_answer_except_from"] is None
    assert "deny_answers" not in (await _views_in_bundle(db_session, group.id))["guest"]


async def test_enabled_view_ships_the_preset_and_normalised_exceptions(
    client: AsyncClient, db_session: AsyncSession
):
    hdr = await _user(db_session, superadmin=True)
    group = await _group(db_session)
    r = await _post(
        client,
        hdr,
        group.id,
        "guest",
        deny_answer_private=True,
        deny_answer_except_from=[" Partner.Example.com. ", "corp.example", "corp.example"],
    )
    assert r.status_code == 201, r.text
    assert r.json()["deny_answer_except_from"] == ["partner.example.com", "corp.example"]
    views = await _views_in_bundle(db_session, group.id)
    assert views["guest"]["deny_answers"] == {
        "addresses": list(PRIVATE_ANSWER_PRESET),
        "except_from": ["partner.example.com", "corp.example"],
    }
    assert "10.0.0.0/8" in PRIVATE_ANSWER_PRESET and "fc00::/7" in PRIVATE_ANSWER_PRESET


async def test_custom_ranges_replace_the_preset_and_update_moves_the_bundle(
    client: AsyncClient, db_session: AsyncSession
):
    hdr = await _user(db_session, superadmin=True)
    group = await _group(db_session)
    vid = (await _post(client, hdr, group.id, "guest")).json()["id"]
    url = f"/api/v1/dns/groups/{group.id}/views/{vid}"
    r = await client.put(
        url, headers=hdr, json={"deny_answer_private": True, "deny_answer_ranges": ["10.1.2.3/8"]}
    )
    assert r.status_code == 200, r.text
    assert r.json()["deny_answer_ranges"] == ["10.0.0.0/8"]
    got = (await _views_in_bundle(db_session, group.id))["guest"]["deny_answers"]
    assert got == {"addresses": ["10.0.0.0/8"], "except_from": []}
    audit = (
        (await db_session.execute(select(AuditLog).where(AuditLog.resource_id == vid)))
        .scalars()
        .all()
    )
    assert any("deny_answer_private" in (a.changed_fields or []) for a in audit)
    # Unrelated edits leave it alone; clearing the ranges returns to the preset;
    # turning it off ships nothing again.
    assert (await client.put(url, headers=hdr, json={"description": "x"})).json()[
        "deny_answer_private"
    ] is True
    r = await client.put(url, headers=hdr, json={"deny_answer_ranges": []})
    assert r.json()["deny_answer_ranges"] is None
    got = (await _views_in_bundle(db_session, group.id))["guest"]["deny_answers"]
    assert got["addresses"] == list(PRIVATE_ANSWER_PRESET)
    assert (
        await client.put(url, headers=hdr, json={"deny_answer_private": False})
    ).status_code == 200
    assert "deny_answers" not in (await _views_in_bundle(db_session, group.id))["guest"]
    assert (
        await client.put(url, headers=hdr, json={"deny_answer_private": None})
    ).status_code == 422


async def test_bad_lists_are_refused_with_the_field(client: AsyncClient, db_session: AsyncSession):
    hdr = await _user(db_session, superadmin=True)
    group = await _group(db_session)
    for bad in ("not-an-ip", "fe80::1%eth0", "10.0.0.0/33", '10.0.0.0/8; }; include "x'):
        r = await _post(client, hdr, group.id, "g1", deny_answer_ranges=[bad])
        assert r.status_code == 422, (bad, r.text)
        assert r.json()["detail"]["field"] == "deny_answer_ranges"
    for bad in ('x"; }; zone "evil', "*.example.com", "a b.example.com", "-bad.example.com"):
        r = await _post(client, hdr, group.id, "g1", deny_answer_except_from=[bad])
        assert r.status_code == 422, (bad, r.text)
        assert r.json()["detail"]["field"] == "deny_answer_except_from"


async def test_groups_with_other_drivers_refuse_it_on_edit(
    client: AsyncClient, db_session: AsyncSession
):
    hdr = await _user(db_session, superadmin=True)
    group = await _group(db_session)
    vid = (await _post(client, hdr, group.id, "guest")).json()["id"]
    db_session.add(
        DNSServer(group_id=group.id, name="pdns", driver="powerdns", host="127.0.0.2", port=53)
    )
    await db_session.flush()
    url = f"/api/v1/dns/groups/{group.id}/views/{vid}"
    r = await client.put(url, headers=hdr, json={"deny_answer_private": True})
    assert r.status_code == 422, r.text
    assert "only supported by BIND9" in r.text
    # Leaving it off, and unrelated edits, still go through.
    assert (
        await client.put(url, headers=hdr, json={"deny_answer_private": False})
    ).status_code == 200
    assert (await client.put(url, headers=hdr, json={"description": "x"})).status_code == 200
    # Technitium has no equivalent either.
    tech = await _group(db_session, "technitium")
    assert (await _post(client, hdr, tech.id, "g", deny_answer_private=True)).status_code == 422


async def test_enabling_requires_write_permission(client: AsyncClient, db_session: AsyncSession):
    admin = await _user(db_session, superadmin=True)
    group = await _group(db_session)
    vid = (await _post(client, admin, group.id, "guest")).json()["id"]
    plain = await _user(db_session, superadmin=False)
    url = f"/api/v1/dns/groups/{group.id}/views/{vid}"
    r = await client.put(url, headers=plain, json={"deny_answer_private": True})
    assert r.status_code == 403
    assert (await _post(client, plain, group.id, "x", deny_answer_private=True)).status_code == 403
    assert (await client.get(url.rsplit("/", 1)[0], headers=admin)).json()[0][
        "deny_answer_private"
    ] is False
