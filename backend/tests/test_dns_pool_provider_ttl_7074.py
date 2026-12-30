"""#7074 — a DNS pool's TTL is one its provider takes, and a member the
provider refused is not shown as live.

The provider is a stand-in on the product's own driver class: it refuses a TTL
under its minimum, and the address it is told to. No network.
"""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.core.crypto import encrypt_dict
from app.core.security import create_access_token, hash_password
from app.drivers.dns.cloudflare import CloudflareDNSDriver
from app.drivers.dns.hetzner import HetznerDNSDriver
from app.models.auth import User
from app.models.dns import DNSPool, DNSPoolMember, DNSRecord, DNSServer, DNSServerGroup, DNSZone
from app.services.ai.tools.dns import ListDNSPoolsArgs, list_dns_pools
from app.services.dns.pool_apply import apply_pool_state

ADDRESSES = ("192.0.2.1", "192.0.2.2")


class Provider:
    """What the provider serves, and what it will not take."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, cls: type, minimum: int = 60) -> None:
        self.served: set[str] = set()
        self.refused: set[str] = set()
        self.minimum = minimum

        async def apply(_driver: Any, _server: Any, change: Any) -> None:
            values = [change.record.value]
            if change.rrset:
                values = [m.value for m in change.rrset.members]
            if change.op == "delete":
                self.served.discard(change.record.value)
                return
            if (change.record.ttl or 0) < self.minimum:
                raise RuntimeError(f"ttl must be at least {self.minimum}")
            if self.refused & set(values):
                raise RuntimeError("address not allowed")
            self.served.update(values)

        monkeypatch.setattr(cls, "apply_record_change", apply)


async def _zone(db: AsyncSession, *drivers: str) -> tuple[dict[str, str], DNSZone, User]:
    user = User(
        username=f"u-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.test",
        display_name="Admin",
        hashed_password=hash_password("password123"),
        is_superadmin=True,
    )
    group = DNSServerGroup(name=f"g-{uuid.uuid4().hex[:6]}")
    db.add_all([user, group])
    await db.flush()
    for i, driver in enumerate(drivers):
        db.add(
            DNSServer(
                group_id=group.id,
                driver=driver,
                host="192.0.2.53",
                name=f"{driver}-{uuid.uuid4().hex[:6]}",
                is_primary=i == 0,
                is_enabled=True,
                credentials_encrypted=encrypt_dict({"api_token": "t"}),
            )
        )
    zone = DNSZone(group_id=group.id, name=f"z{uuid.uuid4().hex[:6]}.test.", zone_type="primary")
    db.add(zone)
    await db.commit()
    headers = {"Authorization": f"Bearer {create_access_token(str(user.id))}"}
    return headers, zone, user


def _url(zone: DNSZone) -> str:
    return f"/api/v1/dns/groups/{zone.group_id}/zones/{zone.id}/pools"


def _body(**over: Any) -> dict[str, Any]:
    return {
        "name": "web",
        "record_name": "www",
        "hc_type": "none",
        "members": [{"address": a} for a in ADDRESSES],
        **over,
    }


async def _stored(db: AsyncSession, zone: DNSZone, ttl: int) -> uuid.UUID:
    """A pool as an earlier release stored it: no TTL check, members healthy."""
    pool = DNSPool(
        group_id=zone.group_id,
        zone_id=zone.id,
        name="old",
        record_name="old",
        ttl=ttl,
        hc_type="none",
        members=[DNSPoolMember(address=a, last_check_state="healthy") for a in ADDRESSES],
    )
    db.add(pool)
    await db.commit()
    return pool.id


async def _reconcile(db: AsyncSession, pool_id: uuid.UUID) -> None:
    pool = await db.scalar(
        select(DNSPool)
        .where(DNSPool.id == pool_id)
        .options(selectinload(DNSPool.members))
        .execution_options(populate_existing=True)
    )
    assert pool is not None
    for member in pool.members:
        member.last_check_state = "healthy"
    await apply_pool_state(db, pool)
    await db.commit()


async def _listed(client: AsyncClient, headers: dict[str, str], pool_id: uuid.UUID) -> Any:
    rows = (await client.get("/api/v1/dns/pools", headers=headers)).json()
    return next(r for r in rows if r["id"] == str(pool_id))


@pytest.mark.parametrize("drivers", [("hetzner",), ("bind9", "hetzner")])
async def test_a_ttl_the_provider_refuses_is_refused(
    client: AsyncClient, db_session: AsyncSession, drivers: tuple[str, ...]
) -> None:
    h, zone, _ = await _zone(db_session, *drivers)
    r = await client.post(_url(zone), headers=h, json=_body(ttl=30))
    assert r.status_code == 422, r.text
    assert "hetzner" in r.json()["detail"] and "60" in r.json()["detail"]

    ok = await client.post(_url(zone), headers=h, json=_body(ttl=60))
    assert ok.status_code == 201, ok.text


@pytest.mark.parametrize(
    "driver,ttl",
    [("hetzner", 60), ("cloudflare", 60), ("digitalocean", 30), ("bind9", 30), ("route53", 30)],
)
async def test_a_pool_without_a_ttl_gets_one_the_group_takes(
    client: AsyncClient, db_session: AsyncSession, driver: str, ttl: int
) -> None:
    h, zone, _ = await _zone(db_session, driver)
    r = await client.post(_url(zone), headers=h, json=_body())
    assert r.status_code == 201, r.text
    assert r.json()["ttl"] == ttl
    assert r.json().get("ttl_warning") is None


async def test_cloudflare_takes_30_for_enterprise_and_says_so(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h, zone, _ = await _zone(db_session, "cloudflare")
    r = await client.post(_url(zone), headers=h, json=_body(ttl=30))
    assert r.status_code == 201, r.text
    assert "Enterprise" in r.json()["ttl_warning"]


@pytest.mark.parametrize("path", ["", "/edit"])
async def test_an_edit_to_a_refused_ttl_is_refused(
    client: AsyncClient, db_session: AsyncSession, path: str
) -> None:
    h, zone, _ = await _zone(db_session, "hetzner")
    pool_id = await _stored(db_session, zone, 300)
    body: dict[str, Any] = {"ttl": 30}
    r = await client.put(
        f"/api/v1/dns/pools/{pool_id}{path}", headers=h, json={"pool": body} if path else body
    )
    assert r.status_code == 422, r.text
    db_session.expire_all()
    assert (await db_session.get(DNSPool, pool_id)).ttl == 300


async def test_a_stored_pool_keeps_its_members_and_says_what_to_change(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    h, zone, user = await _zone(db_session, "hetzner")
    provider = Provider(monkeypatch, HetznerDNSDriver)
    pool_id = await _stored(db_session, zone, 30)
    await _reconcile(db_session, pool_id)

    pool = (await client.get(f"/api/v1/dns/pools/{pool_id}", headers=h)).json()
    assert [m["address"] for m in pool["members"]] == list(ADDRESSES)
    assert "60" in pool["ttl_warning"]
    assert all("at least 60" in m["publish_error"] for m in pool["members"])
    assert (await _listed(client, h, pool_id))["live_count"] == 0
    tool = await list_dns_pools(db_session, user, ListDNSPoolsArgs(zone_id=str(zone.id)))
    assert all(m["publish_error"] for m in tool[0]["members"])
    assert tool[0]["ttl_warning"]

    # Other edits still go through.
    renamed = await client.put(f"/api/v1/dns/pools/{pool_id}", headers=h, json={"name": "new"})
    assert renamed.status_code == 200, renamed.text

    raised = await client.put(f"/api/v1/dns/pools/{pool_id}", headers=h, json={"ttl": 60})
    assert raised.status_code == 200, raised.text
    assert provider.served == set(ADDRESSES)
    pool = (await client.get(f"/api/v1/dns/pools/{pool_id}", headers=h)).json()
    assert pool["ttl_warning"] is None
    assert [m["publish_error"] for m in pool["members"]] == [None, None]
    assert (await _listed(client, h, pool_id))["live_count"] == 2
    records = await db_session.scalars(select(DNSRecord).where(DNSRecord.zone_id == zone.id))
    assert len(records.all()) == 2


async def test_one_refused_member_is_the_only_one_not_live(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    h, zone, _ = await _zone(db_session, "cloudflare")
    provider = Provider(monkeypatch, CloudflareDNSDriver)
    provider.refused.add(ADDRESSES[0])
    pool_id = await _stored(db_session, zone, 60)
    await _reconcile(db_session, pool_id)

    pool = (await client.get(f"/api/v1/dns/pools/{pool_id}", headers=h)).json()
    errors = {m["address"]: m["publish_error"] for m in pool["members"]}
    assert "address not allowed" in errors[ADDRESSES[0]]
    assert errors[ADDRESSES[1]] is None
    assert (await _listed(client, h, pool_id))["live_count"] == 1


async def test_a_refused_ttl_change_leaves_published_members_live(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    h, zone, _ = await _zone(db_session, "cloudflare")
    provider = Provider(monkeypatch, CloudflareDNSDriver)
    pool_id = await _stored(db_session, zone, 300)
    await _reconcile(db_session, pool_id)
    # Accepted for Enterprise, refused by this account.
    r = await client.put(f"/api/v1/dns/pools/{pool_id}", headers=h, json={"ttl": 30})
    assert r.status_code == 200, r.text
    assert provider.served == set(ADDRESSES)
    assert (await _listed(client, h, pool_id))["live_count"] == 2
