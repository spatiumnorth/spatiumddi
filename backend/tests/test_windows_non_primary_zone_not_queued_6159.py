"""#6159 — a non-primary zone is not queued for creation on a Windows server.

The Windows driver creates primary zones only (#6170), so a marked secondary,
stub or forward zone would be retried for good.
"""

from __future__ import annotations

import uuid

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.crypto import encrypt_dict
from app.models.dns import DNSServer, DNSServerGroup, DNSZone
from app.services.dns.record_ops import provision_zone_at_agentless_servers


@pytest.mark.parametrize(
    ("zone_type", "queued"),
    [("primary", True), ("secondary", False), ("stub", False), ("forward", False)],
)
async def test_only_a_primary_zone_is_queued_for_windows(
    db_session: AsyncSession, zone_type: str, queued: bool
) -> None:
    group = DNSServerGroup(name=f"g-{uuid.uuid4().hex[:6]}")
    db_session.add(group)
    await db_session.flush()
    db_session.add(
        DNSServer(
            group_id=group.id,
            driver="windows_dns",
            host="192.0.2.10",
            name="win1",
            is_primary=True,
            is_enabled=True,
            credentials_encrypted=encrypt_dict({"username": "u", "password": "p"}),
        )
    )
    zone = DNSZone(group_id=group.id, name="z6159.example.", zone_type=zone_type, kind="forward")
    db_session.add(zone)
    await db_session.flush()

    assert await provision_zone_at_agentless_servers(db_session, zone) is queued
    assert (zone.agentless_create_due_at is not None) is queued
