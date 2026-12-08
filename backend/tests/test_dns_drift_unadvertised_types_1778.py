"""Drift ignores record types the driver does not advertise (#1778).

The agent-managed Technitium driver reads the zone over AXFR, which returns
every type the daemon holds. URI is not advertised, so SpatiumDDI can never
create or edit it, and listing it as "extra on server" was a permanent
difference nothing could resolve.
"""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.crypto import encrypt_str
from app.drivers.dns import get_driver
from app.drivers.dns.base import RecordData
from app.models.dns import DNSServer, DNSServerGroup, DNSZone
from app.services.dns import drift as drift_mod


async def _setup(db: AsyncSession, driver: str) -> tuple[DNSServerGroup, DNSZone]:
    group = DNSServerGroup(
        name=f"g-{uuid.uuid4().hex[:6]}",
        tsig_key_name="spatium-test",
        tsig_key_secret_encrypted=encrypt_str("c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0MDE="),
    )
    db.add(group)
    await db.flush()
    db.add(
        DNSServer(
            group_id=group.id,
            name="ns1",
            driver=driver,
            host="10.0.0.53",
            port=53,
            is_enabled=True,
            agent_id=uuid.uuid4(),
        )
    )
    zone = DNSZone(group_id=group.id, name="u.example.com.", zone_type="primary", kind="forward")
    db.add(zone)
    await db.flush()
    await db.commit()
    return group, zone


def _fake(driver_name: str, live: list[RecordData]) -> Any:
    real = get_driver(driver_name)

    class _D:
        capabilities = staticmethod(real.capabilities)

        async def pull_zone_records(self, *a: Any, **k: Any) -> list[RecordData]:
            return list(live)

    return _D()


LIVE = [
    RecordData(name="uri", record_type="URI", value='10 1 "https://example.com/a"', ttl=300),
    RecordData(name="rogue", record_type="A", value="10.0.0.9", ttl=300),
]


async def test_technitium_unadvertised_uri_is_not_extra(
    db_session: AsyncSession, monkeypatch: Any
) -> None:
    group, zone = await _setup(db_session, "technitium")
    monkeypatch.setattr(drift_mod, "get_driver", lambda _d: _fake("technitium", LIVE))
    report = await drift_mod.compute_zone_drift(db_session, group_id=group.id, zone=zone)
    extra = {(r.name, r.record_type) for r in report.servers[0].extra_on_server}
    assert extra == {("rogue", "A")}  # control: a modelled type still shows


async def test_bind9_advertised_types_still_reported(
    db_session: AsyncSession, monkeypatch: Any
) -> None:
    group, zone = await _setup(db_session, "bind9")
    live = [
        RecordData(name="l", record_type="LOC", value="37 23 N 121 59 W 7m", ttl=300),
        RecordData(name="c", record_type="CAA", value="0 issue a.org", ttl=300),
    ]
    monkeypatch.setattr(drift_mod, "get_driver", lambda _d: _fake("bind9", live))
    report = await drift_mod.compute_zone_drift(db_session, group_id=group.id, zone=zone)
    extra = {r.record_type for r in report.servers[0].extra_on_server}
    assert extra == {"LOC", "CAA"}
