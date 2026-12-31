"""#7391 — "unsign the zone" says that the DS record at the parent goes first.

Unsigning under a DS takes the zone offline for validating resolvers. Every
text that names Unsign as a remedy says the order, the DS set an unsign clears
stays readable, and the API acts as before (SpatiumDDI does not ask the parent,
so it refuses nothing on it).
"""

from __future__ import annotations

import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.auth import User
from app.models.dns import DNSServer, DNSServerGroup, DNSZone
from app.services import alerts
from app.services.ai import operations_writes
from app.services.dns import dnssec_signers, signed_zone_ttl

DS = "1002 13 2 " + "ab" * 32
SAYS = "remove its DS record at the parent"


async def _superadmin(db: AsyncSession) -> User:
    u = User(
        username=f"u-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.test",
        display_name="x",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    u.groups = []
    db.add(u)
    await db.flush()
    return u


async def _signed_zone(db: AsyncSession, servers: int = 1) -> DNSZone:
    g = DNSServerGroup(name=f"g-{uuid.uuid4().hex[:6]}")
    db.add(g)
    await db.flush()
    for i in range(servers):
        db.add(
            DNSServer(
                group_id=g.id,
                driver="powerdns",
                host=f"10.0.0.{i + 1}",
                name=f"pdns{i}-{uuid.uuid4().hex[:6]}",
                is_primary=i == 0,
            )
        )
    zone = DNSZone(
        group_id=g.id,
        name=f"t{uuid.uuid4().hex[:6]}.example.",
        zone_type="primary",
        kind="forward",
        primary_ns="ns1.example.",
        admin_email="a.example.",
        dnssec_enabled=True,
        dnssec_ds_records=[DS],
    )
    db.add(zone)
    await db.commit()
    return zone


def test_the_refusals_and_the_audit_note_say_the_order() -> None:
    texts = [
        dnssec_signers.add_server_refusal_message("g", 1),
        dnssec_signers.register_warning_message("g", "ns2", 1, 2),
        signed_zone_ttl.record_refusal_text("z.example.", "www", "A", 172800),
    ]
    for text in texts:
        assert SAYS in text, text
        assert "TTL to run out" in text, text


@pytest.mark.asyncio
async def test_the_multi_signer_alert_says_the_order(db_session: AsyncSession) -> None:
    await _signed_zone(db_session, servers=2)
    matches = await alerts._matching_dnssec_multi_signer_subjects(db_session, None)  # type: ignore[arg-type]
    assert len(matches) == 1
    assert SAYS in matches[0][2]


@pytest.mark.asyncio
@pytest.mark.parametrize("via", ["unsign", "update"])
async def test_the_ds_set_stays_readable_after_an_unsign(
    client: AsyncClient, db_session: AsyncSession, via: str
) -> None:
    zone = await _signed_zone(db_session)
    user = await _superadmin(db_session)
    await db_session.commit()
    headers = {"Authorization": f"Bearer {create_access_token(str(user.id))}"}
    base = f"/api/v1/dns/groups/{zone.group_id}/zones/{zone.id}"

    before = (await client.get(f"{base}/dnssec/info", headers=headers)).json()
    assert before["unsigned_ds_records"] == []

    # The API takes no new flag: it acts on the first call, as before.
    if via == "unsign":
        r = await client.post(f"{base}/dnssec/unsign", headers=headers)
    else:
        r = await client.put(base, json={"dnssec_enabled": False}, headers=headers)
    assert r.status_code == 200, r.text

    after = (await client.get(f"{base}/dnssec/info", headers=headers)).json()
    assert after["dnssec_ds_records"] == []
    assert after["unsigned_ds_records"] == [DS]

    # A second unsign has nothing to clear and must not hide the DS.
    r = await client.post(f"{base}/dnssec/unsign", headers=headers)
    assert r.status_code == 200, r.text
    after = (await client.get(f"{base}/dnssec/info", headers=headers)).json()
    assert after["unsigned_ds_records"] == [DS]


@pytest.mark.asyncio
async def test_the_copilot_preview_says_the_order_and_shows_the_ds(
    db_session: AsyncSession,
) -> None:
    zone = await _signed_zone(db_session)
    user = await _superadmin(db_session)
    preview = await operations_writes._preview_unsign_zone_dnssec(
        db_session,
        user,
        operations_writes.UnsignZoneDNSSECArgs(group_id=zone.group_id, zone_id=zone.id),
    )
    assert preview.ok, preview.detail
    assert SAYS in preview.preview_text
    assert DS in preview.preview_text
