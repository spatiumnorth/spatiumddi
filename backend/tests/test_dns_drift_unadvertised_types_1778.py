"""Drift on the agent-managed Technitium ignores URI (#1778).

That driver reads the zone over AXFR, which returns every type the daemon
holds. URI is not modelled, so SpatiumDDI can never create or edit it, and
listing it as "extra on server" was a permanent difference nothing could
resolve. The filter is the Technitium driver's pull (as on technitium_api),
not drift's: BIND9 keeps reporting every type its transfer carries.
"""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.crypto import encrypt_str
from app.drivers.dns import _axfr as _axfr_mod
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


def _wire(monkeypatch: Any, live: list[RecordData]) -> None:
    """Answer every AXFR with ``live``, so the real driver's pull runs."""

    async def _axfr(**_k: Any) -> list[RecordData]:
        return list(live)

    monkeypatch.setattr(_axfr_mod, "axfr_zone_records", _axfr)


LIVE = [
    RecordData(name="uri", record_type="URI", value='10 1 "https://example.com/a"', ttl=300),
    RecordData(name="rogue", record_type="A", value="10.0.0.9", ttl=300),
]


async def test_technitium_unmodelled_uri_is_not_extra(
    db_session: AsyncSession, monkeypatch: Any
) -> None:
    group, zone = await _setup(db_session, "technitium")
    _wire(monkeypatch, LIVE)
    report = await drift_mod.compute_zone_drift(db_session, group_id=group.id, zone=zone)
    assert report.servers[0].error is None
    extra = {(r.name, r.record_type) for r in report.servers[0].extra_on_server}
    assert extra == {("rogue", "A")}  # control: a modelled type still shows


async def test_bind9_still_reports_types_it_does_not_advertise(
    db_session: AsyncSession, monkeypatch: Any
) -> None:
    """The URI filter is Technitium's, not drift's: on BIND9 an operator's
    hand-added record of a type the driver does not advertise (URI, HINFO,
    a parent-side DS) is real drift and must stay visible."""
    group, zone = await _setup(db_session, "bind9")
    advertised = set(get_driver("bind9").capabilities()["record_types"])
    live = [
        RecordData(name="l", record_type="LOC", value="37 23 N 121 59 W 7m", ttl=300),
        RecordData(name="u", record_type="URI", value='10 1 "https://example.com/a"', ttl=300),
        RecordData(name="h", record_type="HINFO", value='"PC" "Linux"', ttl=300),
        RecordData(name="sub", record_type="DS", value="12345 13 2 " + "ab" * 32, ttl=300),
    ]
    assert {"URI", "HINFO", "DS"}.isdisjoint(advertised)  # the premise
    _wire(monkeypatch, live)
    report = await drift_mod.compute_zone_drift(db_session, group_id=group.id, zone=zone)
    assert report.servers[0].error is None
    extra = {r.record_type for r in report.servers[0].extra_on_server}
    assert extra == {"LOC", "URI", "HINFO", "DS"}
