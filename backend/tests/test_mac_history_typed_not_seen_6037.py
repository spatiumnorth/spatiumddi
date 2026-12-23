"""#6037: a MAC somebody typed on an address is not one that answered."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.alerts import AlertRule
from app.models.auth import User
from app.models.ipam import IPAddress, IpMacHistory
from app.services.ai.tools.new_devices import FindNewDevicesArgs, find_new_devices
from app.services.alerts import (
    _matching_new_mac_seen_subjects,
    _matching_unknown_mac_in_static_range_subjects,
)
from app.services.e911.resolver import _mac_from_ip
from app.services.ipam.discovery import record_mac_observation
from app.services.ipam.mac_history import record_mac_history
from app.services.ipam.presence import lookup_presence
from tests.test_dhcp_static_readdress_live_lease import _superadmin_token
from tests.test_mac_history_classify_5957 import GLOBAL_MAC, _hist, _ip

OTHER_MAC = "00:11:22:33:44:66"
SQUAT = AlertRule(name="s", rule_type="unknown_mac_in_static_range", severity="warning")
NEW_MAC = AlertRule(name="n", rule_type="new_mac_seen", severity="info")


async def _auth(db: AsyncSession) -> dict[str, str]:
    return {"Authorization": f"Bearer {await _superadmin_token(db)}"}


async def _age(db: AsyncSession, row: IpMacHistory, days: int) -> datetime:
    then = datetime.now(UTC) - timedelta(days=days)
    row.first_seen = then
    row.last_seen = then
    await db.commit()
    return then


@pytest.mark.asyncio
async def test_a_corrected_reservation_mac_is_not_a_squatter(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _auth(db_session)
    seed = await _ip(db_session)
    await db_session.commit()
    r = await client.post(
        f"/api/v1/ipam/subnets/{seed.subnet_id}/addresses",
        headers=headers,
        json={
            "address": "10.57.0.9",
            "hostname": "h",
            "status": "reserved",
            "mac_address": GLOBAL_MAC,
        },
    )
    assert r.status_code == 201, r.text
    r = await client.put(
        f"/api/v1/ipam/addresses/{r.json()['id']}",
        headers=headers,
        json={"mac_address": OTHER_MAC},
    )
    assert r.status_code == 200, r.text

    assert await _matching_unknown_mac_in_static_range_subjects(db_session, SQUAT) == []
    r = await client.get("/api/v1/ipam/reports/hygiene", headers=headers)
    assert r.status_code == 200, r.text
    assert r.json()["unknown_mac_in_static_range"] == []


@pytest.mark.asyncio
async def test_a_sighting_of_a_typed_mac_counts_and_a_save_does_not_restamp_it(
    db_session: AsyncSession,
) -> None:
    ip = await _ip(db_session)
    ip.status = "reserved"
    ip.mac_address = OTHER_MAC
    await db_session.flush()
    await record_mac_history(db_session, ip.id, GLOBAL_MAC, source="ipam")
    await record_mac_observation(db_session, ip.id, GLOBAL_MAC, source="sweep")
    row = await _hist(db_session, ip)
    await db_session.refresh(row)
    seen = await _age(db_session, row, days=30)

    # Sighted 30 days ago: outside the window, and a later write is no sighting.
    await record_mac_history(db_session, ip.id, GLOBAL_MAC, source="ipam")
    await db_session.commit()
    await db_session.refresh(row)
    assert row.last_seen == seen
    assert await _matching_unknown_mac_in_static_range_subjects(db_session, SQUAT) == []
    ((result, _, _),) = await lookup_presence(db_session, User(is_superadmin=True), [GLOBAL_MAC])
    assert result.last_seen_at == seen

    # It answers again: that counts.
    await record_mac_observation(db_session, ip.id, GLOBAL_MAC, source="sweep")
    await db_session.commit()
    ((subject, _, message),) = await _matching_unknown_mac_in_static_range_subjects(
        db_session, SQUAT
    )
    assert subject == str(ip.id)
    assert GLOBAL_MAC in message


@pytest.mark.asyncio
@pytest.mark.parametrize("path", ["sweep", "dhcp_lease"])
async def test_a_typed_mac_is_a_new_device_only_once_seen(
    client: AsyncClient, db_session: AsyncSession, path: str
) -> None:
    headers = await _auth(db_session)
    ip = await _ip(db_session)
    ip.status = "dhcp"
    await db_session.flush()
    await record_mac_history(db_session, ip.id, GLOBAL_MAC, source="ipam")
    row = await _hist(db_session, ip)
    await _age(db_session, row, days=30)
    user = User(is_superadmin=True)

    r = await client.get("/api/v1/new-devices/sightings", headers=headers)
    assert r.json()["items"] == []
    r = await client.get("/api/v1/new-devices/summary", headers=headers)
    assert r.json()["new_count"] == 0
    assert await _matching_new_mac_seen_subjects(db_session, NEW_MAC) == []
    args = FindNewDevicesArgs(since_hours=24 * 365)
    assert await find_new_devices(db_session, user, args) == []

    # First sighting a month after it was typed: first seen now.
    if path == "sweep":
        result = await record_mac_observation(db_session, ip.id, GLOBAL_MAC)
        assert result is not None and result.is_first_seen_new
    else:
        await record_mac_history(db_session, ip.id, GLOBAL_MAC, source=path)
    await db_session.commit()
    ((_, _, message),) = await _matching_new_mac_seen_subjects(db_session, NEW_MAC)
    assert f"(source: {path})" in message
    r = await client.get("/api/v1/new-devices/summary", headers=headers)
    assert r.json()["new_last_24h"] == 1
    assert len(await find_new_devices(db_session, user, FindNewDevicesArgs())) == 1

    # A second sighting is not another first one.
    again = await record_mac_observation(db_session, ip.id, GLOBAL_MAC)
    assert again is not None and not again.is_new_row


@pytest.mark.asyncio
async def test_e911_does_not_infer_a_mac_from_a_typed_row(db_session: AsyncSession) -> None:
    ip: IPAddress = await _ip(db_session)
    await record_mac_history(db_session, ip.id, GLOBAL_MAC, source="ipam")
    await db_session.commit()
    now = datetime.now(UTC)
    mac, _ = await _mac_from_ip(db_session, "10.57.0.5", now, subnet=None)
    assert mac is None

    await record_mac_observation(db_session, ip.id, GLOBAL_MAC, source="snmp")
    await db_session.commit()
    mac, _ = await _mac_from_ip(db_session, "10.57.0.5", now, subnet=None)
    assert mac == GLOBAL_MAC


@pytest.mark.asyncio
@pytest.mark.parametrize("mirror", ["unifi", "proxmox"])
async def test_a_save_does_not_turn_a_mirrored_mac_into_a_typed_one(
    db_session: AsyncSession, mirror: str
) -> None:
    ip = await _ip(db_session)
    ip.status = "dhcp"
    await db_session.flush()
    await record_mac_history(db_session, ip.id, GLOBAL_MAC, source=mirror)
    # An address save or a reservation writes the same MAC again.
    await record_mac_history(db_session, ip.id, GLOBAL_MAC, source="ipam")
    await record_mac_history(db_session, ip.id, GLOBAL_MAC, source="dhcp_static")
    await db_session.commit()

    ((_, _, message),) = await _matching_new_mac_seen_subjects(db_session, NEW_MAC)
    assert f"(source: {mirror})" in message
    mac, _ = await _mac_from_ip(db_session, "10.57.0.5", datetime.now(UTC), subnet=None)
    assert mac == GLOBAL_MAC


@pytest.mark.asyncio
async def test_a_typed_mac_a_mirror_then_reports_is_first_seen_then(
    db_session: AsyncSession,
) -> None:
    ip = await _ip(db_session)
    ip.status = "dhcp"
    await db_session.flush()
    await record_mac_history(db_session, ip.id, GLOBAL_MAC, source="ipam")
    row = await _hist(db_session, ip)
    then = await _age(db_session, row, days=30)

    await record_mac_history(db_session, ip.id, GLOBAL_MAC, source="unifi")
    await db_session.commit()
    await db_session.refresh(row)
    assert row.first_seen > then
    ((_, _, message),) = await _matching_new_mac_seen_subjects(db_session, NEW_MAC)
    assert "(source: unifi)" in message


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "spelling", ["00:11:22:33:44:AA", "00-11-22-33-44-aa", "0011.2233.44aa", "0011223344AA"]
)
async def test_every_spelling_of_a_typed_mac_is_the_same_row(
    db_session: AsyncSession, spelling: str
) -> None:
    ip = await _ip(db_session)
    ip.status = "dhcp"
    await db_session.flush()
    await record_mac_history(db_session, ip.id, spelling, source="ipam")
    assert await _matching_new_mac_seen_subjects(db_session, NEW_MAC) == []

    result = await record_mac_observation(db_session, ip.id, "00:11:22:33:44:aa")
    await db_session.commit()
    assert result is not None and result.is_first_seen_new
    assert len(await _matching_new_mac_seen_subjects(db_session, NEW_MAC)) == 1


@pytest.mark.asyncio
async def test_an_older_sighting_of_a_typed_mac_sets_its_times(db_session: AsyncSession) -> None:
    """A replayed lease older than the typing (#6144) is still the first time
    the MAC was seen; one older than a real sighting then changes nothing."""
    row = await _ip(db_session)
    await record_mac_history(db_session, row.id, GLOBAL_MAC, source="ipam")
    await db_session.commit()
    seen = datetime.now(UTC) - timedelta(hours=3)

    res = await record_mac_observation(
        db_session, row.id, GLOBAL_MAC, source="dhcp_lease", seen_at=seen
    )
    assert res is not None and res.is_new_row
    hist = await _hist(db_session, row)
    await db_session.refresh(hist)
    assert (hist.source, hist.first_seen, hist.last_seen) == ("dhcp_lease", seen, seen)

    res = await record_mac_observation(
        db_session, row.id, GLOBAL_MAC, source="sweep", seen_at=seen - timedelta(hours=1)
    )
    assert res is not None and not res.is_new_row
    await db_session.refresh(hist)
    assert (hist.source, hist.first_seen, hist.last_seen) == ("dhcp_lease", seen, seen)
