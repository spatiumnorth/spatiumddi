"""BIND9 ixfr-from-differences, max-journal-size and notify-defer group options (#3576).

The three options are stored, validated, audited, shipped in the agent bundle
(so the etag moves) and refused on groups whose driver cannot apply them.
"""

from __future__ import annotations

import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.auth import User
from app.models.dns import DNSServer, DNSServerGroup
from app.services.dns.agent_config import build_config_bundle


async def _superadmin(db: AsyncSession) -> dict[str, str]:
    u = User(
        username=f"sa-{uuid.uuid4().hex[:6]}",
        email=f"{uuid.uuid4().hex[:6]}@t.io",
        display_name="sa",
        hashed_password=hash_password("password123"),
        is_superadmin=True,
    )
    u.groups = []
    db.add(u)
    await db.flush()
    return {"Authorization": f"Bearer {create_access_token(str(u.id))}"}


async def _bundle(db: AsyncSession, server_id: uuid.UUID) -> dict:
    db.expire_all()
    server = await db.get(DNSServer, server_id)
    assert server is not None
    return await build_config_bundle(db, server)


async def _group(db: AsyncSession, driver: str = "bind9") -> tuple[DNSServerGroup, DNSServer]:
    g = DNSServerGroup(name=f"g-{uuid.uuid4().hex[:6]}")
    db.add(g)
    await db.flush()
    s = DNSServer(group_id=g.id, name="ns1", driver=driver, host="ns1", port=53)
    db.add(s)
    await db.flush()
    return g, s


_BODY = {"ixfr_from_differences": "yes", "max_journal_size": 10485760, "notify_defer": 30}


@pytest.mark.asyncio
async def test_options_round_trip_reach_the_bundle_and_move_the_etag(
    client: AsyncClient, db_session: AsyncSession
):
    headers = await _superadmin(db_session)
    group, server = await _group(db_session)
    sid = server.id
    await db_session.commit()
    before = await _bundle(db_session, sid)
    for k in _BODY:
        assert before["options"][k] is None

    r = await client.put(f"/api/v1/dns/groups/{group.id}/options", json=_BODY, headers=headers)
    assert r.status_code == 200, r.text
    for k, v in _BODY.items():
        assert r.json()[k] == v

    after = await _bundle(db_session, sid)
    for k, v in _BODY.items():
        assert after["options"][k] == v
    assert after["etag"] != before["etag"]


@pytest.mark.asyncio
async def test_options_can_be_cleared(client: AsyncClient, db_session: AsyncSession):
    headers = await _superadmin(db_session)
    group, _ = await _group(db_session)
    await db_session.commit()
    url = f"/api/v1/dns/groups/{group.id}/options"
    assert (await client.put(url, json=_BODY, headers=headers)).status_code == 200
    r = await client.put(url, json={k: None for k in _BODY}, headers=headers)
    assert r.status_code == 200, r.text
    for k in _BODY:
        assert r.json()[k] is None


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "body",
    [
        {"max_journal_size": -1},
        {"max_journal_size": 0},
        {"max_journal_size": 4095},
        {"max_journal_size": 1099511627777},
        {"max_journal_size": "big"},
        {"notify_defer": 0},
        {"notify_defer": -5},
        {"notify_defer": 86401},
        {"ixfr_from_differences": "maybe"},
        {"ixfr_from_differences": "yes; }; zone"},
    ],
)
async def test_out_of_range_values_are_422(
    client: AsyncClient, db_session: AsyncSession, body: dict
):
    headers = await _superadmin(db_session)
    group, _ = await _group(db_session)
    await db_session.commit()
    r = await client.put(f"/api/v1/dns/groups/{group.id}/options", json=body, headers=headers)
    assert r.status_code == 422, r.text
    assert next(iter(body)) in str(r.json()["detail"])


@pytest.mark.asyncio
@pytest.mark.parametrize("value", ["yes", "no", "primary", "secondary"])
async def test_every_ixfr_choice_is_accepted(
    client: AsyncClient, db_session: AsyncSession, value: str
):
    headers = await _superadmin(db_session)
    group, _ = await _group(db_session)
    await db_session.commit()
    r = await client.put(
        f"/api/v1/dns/groups/{group.id}/options",
        json={"ixfr_from_differences": value},
        headers=headers,
    )
    assert r.status_code == 200, r.text
    assert r.json()["ixfr_from_differences"] == value


@pytest.mark.asyncio
@pytest.mark.parametrize("driver", ["powerdns", "technitium"])
async def test_groups_that_cannot_apply_the_options_refuse_them(
    client: AsyncClient, db_session: AsyncSession, driver: str
):
    headers = await _superadmin(db_session)
    group, _ = await _group(db_session, driver)
    await db_session.commit()
    for body in (
        {"ixfr_from_differences": "yes"},
        {"max_journal_size": 1048576},
        {"notify_defer": 30},
    ):
        r = await client.put(f"/api/v1/dns/groups/{group.id}/options", json=body, headers=headers)
        assert r.status_code == 422, (body, r.text)


@pytest.mark.asyncio
async def test_a_non_admin_is_refused(client: AsyncClient, db_session: AsyncSession):
    group, _ = await _group(db_session)
    u = User(
        username=f"u-{uuid.uuid4().hex[:6]}",
        email=f"{uuid.uuid4().hex[:6]}@t.io",
        display_name="u",
        hashed_password=hash_password("password123"),
        is_superadmin=False,
    )
    u.groups = []
    db_session.add(u)
    await db_session.flush()
    headers = {"Authorization": f"Bearer {create_access_token(str(u.id))}"}
    await db_session.commit()
    r = await client.put(f"/api/v1/dns/groups/{group.id}/options", json=_BODY, headers=headers)
    assert r.status_code == 403, r.text


@pytest.mark.asyncio
async def test_the_change_is_audited(client: AsyncClient, db_session: AsyncSession):
    from sqlalchemy import select

    from app.models.audit import AuditLog

    headers = await _superadmin(db_session)
    group, _ = await _group(db_session)
    await db_session.commit()
    r = await client.put(
        f"/api/v1/dns/groups/{group.id}/options", json={"notify_defer": 30}, headers=headers
    )
    assert r.status_code == 200, r.text
    rows = (
        (
            await db_session.execute(
                select(AuditLog).where(AuditLog.resource_type == "dns_server_options")
            )
        )
        .scalars()
        .all()
    )
    assert "notify_defer" in [f for row in rows for f in (row.changed_fields or [])]


@pytest.mark.asyncio
async def test_the_copilot_settings_read_tool_shows_the_options(db_session: AsyncSession):
    from app.models.dns import DNSServerOptions
    from app.services.ai.tools.dns import (
        FindDNSRateLimitSettingsArgs,
        find_dns_rate_limit_settings,
    )

    group, _ = await _group(db_session)
    user = User(
        username="mcp", email="m@t.io", display_name="m", hashed_password="x", is_superadmin=True
    )
    out = await find_dns_rate_limit_settings(
        db_session, user, FindDNSRateLimitSettingsArgs(group_id=group.id)
    )
    assert all(out["groups"][0][k] is None for k in _BODY)
    db_session.add(DNSServerOptions(group_id=group.id, **_BODY))
    await db_session.flush()
    out = await find_dns_rate_limit_settings(
        db_session, user, FindDNSRateLimitSettingsArgs(group_id=group.id)
    )
    for k, v in _BODY.items():
        assert out["groups"][0][k] == v
