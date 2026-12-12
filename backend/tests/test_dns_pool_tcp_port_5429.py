"""#5429 — the pool API refuses a TCP health check with no port, as Edit pool does."""

from __future__ import annotations

import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dns import DNSPool
from tests.test_dns_pool_zone_type_4390 import _setup

BODY = {"name": "p", "record_name": "www", "members": [{"address": "192.0.2.46"}]}


def _url(gid: uuid.UUID, zid: uuid.UUID) -> str:
    return f"/api/v1/dns/groups/{gid}/zones/{zid}/pools"


@pytest.mark.asyncio
async def test_create_defaults_without_port_is_422(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h, gid, zid = await _setup(db_session)
    r = await client.post(_url(gid, zid), headers=h, json=BODY)
    assert r.status_code == 422, r.text
    assert "target port" in r.text


@pytest.mark.asyncio
async def test_create_tcp_with_port_and_other_types_without(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h, gid, zid = await _setup(db_session)
    r = await client.post(
        _url(gid, zid), headers=h, json={**BODY, "hc_type": "tcp", "hc_target_port": 443}
    )
    assert r.status_code == 201, r.text
    r = await client.post(
        _url(gid, zid),
        headers=h,
        json={**BODY, "name": "q", "record_name": "w2", "hc_type": "http"},
    )
    assert r.status_code == 201, r.text


@pytest.mark.asyncio
async def test_update_refuses_tcp_without_port_but_unrelated_edit_ok(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h, gid, zid = await _setup(db_session)
    r = await client.post(_url(gid, zid), headers=h, json={**BODY, "hc_type": "http"})
    assert r.status_code == 201, r.text
    pid = r.json()["id"]
    url = f"/api/v1/dns/pools/{pid}"
    assert (await client.put(url, headers=h, json={"hc_type": "tcp"})).status_code == 422
    r = await client.put(url, headers=h, json={"hc_type": "tcp", "hc_target_port": 80})
    assert r.status_code == 200, r.text
    r = await client.put(url, headers=h, json={"hc_target_port": None})
    assert r.status_code == 422
    # a pool already stored as tcp/no port can still be edited for other fields
    pool = await db_session.get(DNSPool, uuid.UUID(pid))
    pool.hc_target_port = None
    await db_session.commit()
    r = await client.put(url, headers=h, json={"description": "x"})
    assert r.status_code == 200, r.text


@pytest.mark.asyncio
@pytest.mark.parametrize("port", [0, -1, 65536, 70000])
async def test_out_of_range_port_is_422(
    client: AsyncClient, db_session: AsyncSession, port: int
) -> None:
    h, gid, zid = await _setup(db_session)
    r = await client.post(
        _url(gid, zid), headers=h, json={**BODY, "hc_type": "tcp", "hc_target_port": port}
    )
    assert r.status_code == 422, r.text
    r = await client.post(_url(gid, zid), headers=h, json={**BODY, "hc_type": "http"})
    assert r.status_code == 201, r.text
    url = f"/api/v1/dns/pools/{r.json()['id']}"
    r = await client.put(url, headers=h, json={"hc_target_port": port})
    assert r.status_code == 422, r.text
    pool = await db_session.get(DNSPool, uuid.UUID(url.rsplit("/", 1)[1]))
    await db_session.refresh(pool)
    assert pool.hc_target_port is None
    r = await client.put(url, headers=h, json={"hc_target_port": 65535})
    assert r.status_code == 200, r.text
