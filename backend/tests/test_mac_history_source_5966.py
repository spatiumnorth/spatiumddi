"""#5966: a MAC written to an address must not read as a sweep's finding."""

from __future__ import annotations

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.alerts import AlertRule
from app.models.auth import User
from app.services.alerts import _matching_new_mac_seen_subjects
from app.services.dhcp.static_ipam import upsert_ipam_for_static
from app.services.ipam.discovery import record_mac_observation
from app.services.ipam.presence import lookup_presence
from tests.test_dhcp_static_readdress_live_lease import (
    OLD,
    _group,
    _reservation,
    _row,
    _scope,
    _superadmin_token,
)
from tests.test_mac_history_classify_5957 import GLOBAL_MAC, _hist, _ip


@pytest.mark.asyncio
async def test_ipam_create_reads_as_ipam_in_the_alert_and_api(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = {"Authorization": f"Bearer {await _superadmin_token(db_session)}"}
    seed = await _ip(db_session)
    await db_session.commit()

    r = await client.post(
        f"/api/v1/ipam/subnets/{seed.subnet_id}/addresses",
        headers=headers,
        json={"address": "10.57.0.9", "hostname": "h", "status": "dhcp", "mac_address": GLOBAL_MAC},
    )
    assert r.status_code == 201, r.text

    rule = AlertRule(name="r", rule_type="new_mac_seen", severity="info")
    ((_, _, message),) = await _matching_new_mac_seen_subjects(db_session, rule)
    assert "(source: ipam)" in message
    r = await client.get("/api/v1/new-devices/sightings", headers=headers)
    assert r.status_code == 200, r.text
    assert [s["source"] for s in r.json()["items"]] == ["ipam"]


@pytest.mark.asyncio
async def test_reservation_mirror_reads_as_dhcp_static(db_session: AsyncSession) -> None:
    grp, _ = await _group(db_session, servers=0)
    subnet, scope = await _scope(db_session, grp)
    st = await _reservation(db_session, scope)
    row = await _row(db_session, subnet, OLD)
    assert row is not None
    assert (await _hist(db_session, row)).source == "dhcp_static"

    # A later observation takes the row over, and a later write takes it back.
    await record_mac_observation(db_session, row.id, str(st.mac_address), source="snmp")
    hist = await _hist(db_session, row)
    await db_session.refresh(hist)
    assert hist.source == "snmp"
    await upsert_ipam_for_static(db_session, scope, st, action="update")
    await db_session.refresh(hist)
    assert hist.source == "dhcp_static"


@pytest.mark.asyncio
async def test_an_edit_is_not_a_presence_sighting(db_session: AsyncSession) -> None:
    from app.services.ipam.mac_history import record_mac_history

    ip = await _ip(db_session)
    await record_mac_history(db_session, ip.id, GLOBAL_MAC, source="ipam")
    await db_session.commit()

    ((result, _, _),) = await lookup_presence(db_session, User(is_superadmin=True), [GLOBAL_MAC])
    assert result.last_seen_at is None
