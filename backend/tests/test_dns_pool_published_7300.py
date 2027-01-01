"""#7300 — "not published" is said of a member the provider does not have, and
only of that."""

from __future__ import annotations

from datetime import timedelta
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.crypto import encrypt_dict
from app.drivers.dns._cloud_base import TTL_NOT_SET
from app.drivers.dns.cloudflare import CloudflareDNSDriver
from app.drivers.dns.hetzner import HetznerDNSDriver
from app.models.dns import DNSPool, DNSServer

from .test_dns_pool_provider_ttl_7074 import (
    ADDRESSES,
    Provider,
    _listed,
    _reconcile,
    _stored,
    _zone,
)


class _Response:
    def __init__(self, body: dict[str, Any], status: int = 200) -> None:
        self.status_code, self.body = status, body

    def json(self) -> dict[str, Any]:
        return self.body


class _Hetzner:
    """Hetzner's RRset API: it adds an address and refuses a TTL under 60."""

    def __init__(self) -> None:
        self.values: list[str] = []
        self.ttl = 60

    async def __aenter__(self) -> _Hetzner:
        return self

    async def __aexit__(self, *_: Any) -> None:
        return None

    async def get(self, path: str, **_: Any) -> _Response:
        if not self.values:
            return _Response({"error": {"code": "not_found", "message": "none"}}, 404)
        records = [{"value": v} for v in self.values]
        return _Response({"rrset": {"ttl": self.ttl, "records": records}})

    async def post(self, path: str, json: dict[str, Any]) -> _Response:
        sent = [r["value"] for r in json.get("records", [])]
        ttl = json.get("ttl")
        if ttl is not None and ttl < 60:
            return _Response({"error": {"code": "invalid_input", "message": "ttl too low"}}, 422)
        if path.endswith("/rrsets"):
            self.values, self.ttl = sent, ttl or self.ttl
        elif path.endswith("add_records"):
            self.values += sent
        elif path.endswith("remove_records"):
            self.values = [v for v in self.values if v not in sent]
        elif path.endswith("set_records"):
            self.values = sent
        return _Response({"action": {"status": "success"}})

    async def delete(self, path: str, **_: Any) -> _Response:
        self.values = []
        return _Response({"action": {"status": "success"}})


async def _down_and_back(db: AsyncSession, pool_id: Any) -> None:
    from sqlalchemy.orm import selectinload

    from app.services.dns.pool_apply import apply_pool_state

    for state in ("unhealthy", "healthy"):
        pool = await db.scalar(
            select(DNSPool)
            .where(DNSPool.id == pool_id)
            .options(selectinload(DNSPool.members))
            .execution_options(populate_existing=True)
        )
        assert pool is not None
        member = next(m for m in pool.members if m.address == ADDRESSES[0])
        member.last_check_state = state
        await apply_pool_state(db, pool)
        await db.commit()


async def test_hetzner_takes_the_address_and_refuses_only_the_ttl(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    h, zone, _ = await _zone(db_session, "hetzner")
    hetzner = _Hetzner()
    monkeypatch.setattr(HetznerDNSDriver, "_client", lambda _self, _token: hetzner)
    pool_id = await _stored(db_session, zone, 60)
    await _reconcile(db_session, pool_id)
    assert sorted(hetzner.values) == list(ADDRESSES)
    pool = await db_session.get(DNSPool, pool_id)
    pool.ttl = 30  # stored before the TTL was checked
    await db_session.commit()

    await _down_and_back(db_session, pool_id)

    assert sorted(hetzner.values) == list(ADDRESSES)
    db_session.expire_all()  # the request reads the rows the reconcile wrote
    body = (await client.get(f"/api/v1/dns/pools/{pool_id}", headers=h)).json()
    assert [m["publish_error"] for m in body["members"]] == [None, None]
    assert (await _listed(client, h, pool_id))["live_count"] == 2


async def test_hetzner_says_which_part_it_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    from app.drivers.dns.base import RecordChange, RecordData

    hetzner = _Hetzner()
    hetzner.values = ["192.0.2.9"]
    monkeypatch.setattr(HetznerDNSDriver, "_client", lambda _self, _token: hetzner)
    monkeypatch.setattr(HetznerDNSDriver, "_load_credentials", lambda _s, _v: {"api_token": "t"})
    change = RecordChange(
        op="create",
        zone_name="example.com.",
        record=RecordData(name="www", record_type="A", value=ADDRESSES[0], ttl=30),
        target_serial=1,
    )
    with pytest.raises(Exception) as caught:
        await HetznerDNSDriver().apply_record_change(object(), change)
    assert str(caught.value).startswith(TTL_NOT_SET)
    assert ADDRESSES[0] in hetzner.values


async def test_a_member_never_removed_is_not_called_unpublished(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Cloudflare: the withdrawal waits behind the refused TTL (#7294), so the
    address is still there when the member is back."""
    h, zone, _ = await _zone(db_session, "cloudflare")
    provider = Provider(monkeypatch, CloudflareDNSDriver)
    pool_id = await _stored(db_session, zone, 60)
    await _reconcile(db_session, pool_id)
    r = await client.put(f"/api/v1/dns/pools/{pool_id}", headers=h, json={"ttl": 30})
    assert r.status_code == 200, r.text

    await _down_and_back(db_session, pool_id)

    assert provider.served == set(ADDRESSES)
    db_session.expire_all()
    body = (await client.get(f"/api/v1/dns/pools/{pool_id}", headers=h)).json()
    assert [m["publish_error"] for m in body["members"]] == [None, None]
    assert (await _listed(client, h, pool_id))["live_count"] == 2


async def test_a_server_added_later_that_refuses_the_ttl_has_nothing(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h, zone, _ = await _zone(db_session, "bind9")
    pool_id = await _stored(db_session, zone, 30)
    pool = await db_session.get(DNSPool, pool_id)
    later = DNSServer(
        group_id=zone.group_id,
        driver="hetzner",
        host="192.0.2.54",
        name="hosted",
        is_enabled=True,
        credentials_encrypted=encrypt_dict({"api_token": "t"}),
        created_at=pool.created_at + timedelta(minutes=1),
    )
    db_session.add(later)
    await db_session.commit()

    body = (await client.get(f"/api/v1/dns/pools/{pool_id}", headers=h)).json()
    assert all(m["publish_error"].startswith("hosted: ") for m in body["members"])
    assert (await _listed(client, h, pool_id))["live_count"] == 0

    later.driver = "route53"  # takes 30
    await db_session.commit()
    assert (await _listed(client, h, pool_id))["live_count"] == 2
