"""A resolver entry that is not an IP address is refused, not a 500 (#6518)."""

from __future__ import annotations

import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dnsbl import DNSBLList, DNSBLListing
from app.models.settings import PlatformSettings
from app.services.dnsbl import sweep
from tests.test_ipam_alias_cname_exclusive_2080 import _headers

PROPAGATION_DOORS = ["/api/v1/dns/tools/propagation-check", "/api/v1/tools/dns-propagation"]


@pytest.mark.parametrize("url", PROPAGATION_DOORS)
async def test_propagation_refuses_a_host_name_resolver(
    url: str, client: AsyncClient, db_session: AsyncSession
):
    h = await _headers(db_session)
    await db_session.commit()
    r = await client.post(
        url,
        headers=h,
        json={"name": "p.invalid", "resolvers": ["resolver.apitest.invalid"]},
    )
    assert r.status_code == 422, r.text
    assert "resolver.apitest.invalid" in r.text


async def _settings(db: AsyncSession) -> PlatformSettings:
    row = await db.get(PlatformSettings, 1)
    if row is None:
        row = PlatformSettings(id=1)
        db.add(row)
    await db.commit()
    return row


async def test_dnsbl_settings_take_ip_addresses_only(client: AsyncClient, db_session: AsyncSession):
    h = await _headers(db_session)
    await _settings(db_session)
    r = await client.put(
        "/api/v1/dnsbl/settings", headers=h, json={"dnsbl_query_resolvers": ["not-a-resolver"]}
    )
    assert r.status_code == 422, r.text
    assert "not-a-resolver" in r.text
    # A local resolver on loopback is a normal DNSBL setup; blanks are dropped.
    r = await client.put(
        "/api/v1/dnsbl/settings",
        headers=h,
        json={"dnsbl_query_resolvers": [" 127.0.0.1 ", "", "2001:db8::53"]},
    )
    assert r.status_code == 200, r.text
    assert r.json()["dnsbl_query_resolvers"] == ["127.0.0.1", "2001:db8::53"]


async def _stored_bad_resolver(db: AsyncSession) -> uuid.UUID:
    row = await _settings(db)
    row.dnsbl_query_resolvers = ["not-a-resolver"]
    lst = DNSBLList(name="t6518", zone_suffix="bl.invalid", enabled=True)
    db.add(lst)
    await db.commit()
    return lst.id


async def test_check_with_a_stored_bad_resolver_reports_it(
    client: AsyncClient, db_session: AsyncSession
):
    h = await _headers(db_session)
    list_id = await _stored_bad_resolver(db_session)
    r = await client.post("/api/v1/dnsbl/check", headers=h, json={"ip": "192.0.2.1"})
    assert r.status_code == 200, r.text
    assert r.json()["checked"] == 0
    assert "not-a-resolver" in r.json()["error"]
    listing = (
        await db_session.execute(select(DNSBLListing).where(DNSBLListing.list_id == list_id))
    ).scalar_one()
    assert "not-a-resolver" in (listing.check_error or "")
    assert not listing.listed


async def test_sweep_with_a_stored_bad_resolver_records_it(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
):
    await _stored_bad_resolver(db_session)

    async def _candidates(_db):
        return {"192.0.2.1": "pinned"}

    monkeypatch.setattr(sweep, "derive_candidates", _candidates)
    counters = await sweep.run_sweep(db_session, resolvers=["not-a-resolver"])
    assert counters["errors"] == counters["checks"] == 1
