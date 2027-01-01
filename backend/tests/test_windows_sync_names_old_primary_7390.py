"""Sync with Servers names the empty primary zone an earlier version made on a
Windows server for a forward, stub or secondary zone (#7390)."""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from app.drivers.dns import windows
from app.drivers.dns.windows import WindowsDNSDriver
from app.models.auth import User
from app.models.dns import DNSZone
from tests.test_dns_windows_unread_6171 import _group, _serve_zones, _windows_server


@pytest.mark.parametrize("zone_type", ["forward", "stub", "secondary"])
async def test_a_primary_zone_in_its_place_is_named_and_left_alone(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, zone_type: str
) -> None:
    from app.api.v1.dns.router import _sync_single_server

    group = await _group(db_session)
    server = await _windows_server(db_session, group)
    for name in ("old.test.", "cond.test."):
        db_session.add(
            DNSZone(
                group_id=group.id,
                name=name,
                zone_type=zone_type,
                kind="forward",
                forwarders=["192.0.2.1"],
                masters=["192.0.2.1"],
            )
        )
    user = User(
        username=f"s-{uuid.uuid4().hex[:6]}",
        email=f"{uuid.uuid4().hex[:6]}@example.test",
        display_name="s",
        hashed_password="x",
        is_superadmin=True,
    )
    db_session.add(user)
    await db_session.commit()
    # ``cond.test`` is the legitimate case: the server does not hold it as primary.
    _serve_zones(
        monkeypatch,
        windows._parse_zones(
            '[{"ZoneName": "old.test", "ZoneType": "Primary"},'
            ' {"ZoneName": "cond.test", "ZoneType": "Forwarder"}]'
        ),
    )

    async def _never(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("nothing may be read from or written to these zones")

    for method in ("pull_zone_records", "apply_zone_change", "apply_record_changes"):
        monkeypatch.setattr(WindowsDNSDriver, method, _never)

    result = await _sync_single_server(db_session, server, user)

    (error,) = [e for e in result.zones_push_to_server_errors if "old.test" in e]
    assert "primary zone of this name" in error and f"{zone_type} zone" in error
    assert not any("cond.test" in e for e in result.zones_push_to_server_errors)
    assert not any(i.zone == "old.test" for i in result.items)
