"""BIND9 trust-anchor telemetry (RFC 8145) is off unless a group opts in (#5976).

The API, the bundle each agent polls (and that its ETag moves with the option)
and the control-plane preview renderer. The agent's rendering is covered in
``agent/dns/tests/test_trust_anchor_telemetry_5976.py``.
"""

from __future__ import annotations

import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy import insert, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.drivers.dns.base import ServerOptions
from app.drivers.dns.bind9 import BIND9Driver
from app.models.auth import User
from app.models.dns import DNSServer, DNSServerGroup, DNSServerOptions
from app.services.dns.agent_config import render_bundle_body

pytestmark = pytest.mark.asyncio


async def _headers(db: AsyncSession) -> dict[str, str]:
    tag = uuid.uuid4().hex[:8]
    user = User(
        username=f"u-{tag}",
        email=f"{tag}@example.test",
        display_name="U",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    db.add(user)
    await db.flush()
    return {"Authorization": f"Bearer {create_access_token(str(user.id))}"}


async def _group(db: AsyncSession, driver: str = "bind9") -> DNSServerGroup:
    grp = DNSServerGroup(name=f"g-{uuid.uuid4().hex[:6]}")
    db.add(grp)
    await db.flush()
    db.add(DNSServer(group_id=grp.id, name="ns1", driver=driver, host="10.0.0.53", port=53))
    await db.commit()
    return grp


async def test_defaults_off_and_the_bundle_etag_follows_the_option(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _headers(db_session)
    grp = await _group(db_session)
    url = f"/api/v1/dns/groups/{grp.id}/options"
    server = (
        await db_session.execute(select(DNSServer).where(DNSServer.group_id == grp.id))
    ).scalar_one()

    r = await client.get(url, headers=h)
    assert r.status_code == 200, r.text
    assert r.json()["trust_anchor_telemetry"] is False
    off = await render_bundle_body(db_session, server)
    assert "trust_anchor_telemetry" not in off.body["options"]

    r = await client.put(url, headers=h, json={"trust_anchor_telemetry": True})
    assert r.status_code == 200, r.text
    assert r.json()["trust_anchor_telemetry"] is True
    db_session.expire_all()
    await db_session.refresh(server)
    on = await render_bundle_body(db_session, server)
    assert on.body["options"]["trust_anchor_telemetry"] is True
    assert on.etag != off.etag
    assert on.structural_etag != off.structural_etag


async def test_a_row_written_without_the_column_is_off(db_session: AsyncSession) -> None:
    """The column's server default, which is what every existing group gets."""
    grp = await _group(db_session)
    await db_session.execute(
        insert(DNSServerOptions.__table__).values(id=uuid.uuid4(), group_id=grp.id)
    )
    value = await db_session.scalar(
        text("SELECT trust_anchor_telemetry FROM dns_server_options WHERE group_id = :g"),
        {"g": grp.id},
    )
    assert value is False


@pytest.mark.parametrize("driver", ["powerdns", "technitium"])
async def test_turning_it_on_is_refused_where_nothing_renders_it(
    client: AsyncClient, db_session: AsyncSession, driver: str
) -> None:
    h = await _headers(db_session)
    grp = await _group(db_session, driver)
    r = await client.put(
        f"/api/v1/dns/groups/{grp.id}/options", headers=h, json={"trust_anchor_telemetry": True}
    )
    assert r.status_code == 422, r.text
    assert "trust_anchor_telemetry" in r.text


@pytest.mark.parametrize(("enabled", "value"), [(False, "no"), (True, "yes")])
async def test_preview_renders_the_statement(enabled: bool, value: str) -> None:
    out = BIND9Driver().render_server_config(
        object(), ServerOptions(trust_anchor_telemetry=enabled)
    )
    assert f"trust-anchor-telemetry {value};" in out
