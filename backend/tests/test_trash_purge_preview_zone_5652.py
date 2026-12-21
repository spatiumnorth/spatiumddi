"""A trashed zone's purge request names what the purge removes with it (#5652)."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from tests.test_trash_purge_approval import _module, _policy, _superadmin


@pytest.mark.asyncio
async def test_trash_purge_request_for_a_zone_counts_acls_pools_keys_accounts(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    from app.models.acme import ACMEAccount
    from app.models.dns import DNSKey, DNSPool, DNSServerGroup, DNSZone, DNSZoneUpdateAcl

    await _module(db_session, True)
    await _policy(db_session, "dns_zone", applies_to_superadmin=True)
    group = DNSServerGroup(name=f"g-{uuid.uuid4().hex[:6]}")
    db_session.add(group)
    await db_session.flush()
    zone = DNSZone(
        group_id=group.id,
        name=f"z{uuid.uuid4().hex[:6]}.test.",
        zone_type="primary",
        kind="forward",
        primary_ns="ns1.example.test.",
        admin_email="admin.example.test.",
        deleted_at=datetime.now(UTC),
    )
    db_session.add(zone)
    await db_session.flush()
    db_session.add_all(
        [
            DNSZoneUpdateAcl(
                zone_id=zone.id, seq=0, action="grant", match_kind="ip", ip_cidr="192.0.2.0/24"
            ),
            DNSPool(group_id=group.id, zone_id=zone.id, name="p", record_name="www"),
            DNSKey(zone_id=zone.id, key_tag=1, key_type="ksk", algorithm=13),
            ACMEAccount(
                username=uuid.uuid4().hex,
                password_hash="x",
                subdomain=uuid.uuid4().hex,
                zone_id=zone.id,
            ),
        ]
    )
    await db_session.flush()
    _, h = await _superadmin(db_session)

    r = await client.delete(f"/api/v1/admin/trash/dns_zone/{zone.id}", headers=h)
    assert r.status_code == 202, r.text
    assert (
        "also removes 1 dynamic update ACL entry, 1 DNS pool(s), 1 DNSSEC key(s)"
        " and 1 ACME DNS-01 account(s)" in r.json()["preview_text"]
    )
