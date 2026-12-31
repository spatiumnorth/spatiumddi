"""#7117 — a record brought in from Linode can be changed every way.

Linode sends ``priority: 0`` with every row, and an import stored it: the API
and a scheduled change then refused a new value ("A records do not take
priority"). No network.
"""

from __future__ import annotations

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.drivers.dns.linode import LinodeDNSDriver
from app.models.dns import DNSRecord, DNSZone
from app.services.dns import scheduled_changes
from tests.test_dns_scheduled_changes_4830 import (
    _hdr,
    _make_due,
    _rec,
    _schedule,
    _state,
    _user,
    _zone,
)


def _record_url(zone: DNSZone, rec: DNSRecord) -> str:
    return f"/api/v1/dns/groups/{zone.group_id}/zones/{zone.id}/records/{rec.id}"


@pytest.mark.parametrize(
    "rtype,priority", [("A", None), ("CNAME", None), ("TXT", None), ("MX", 0), ("SRV", 0)]
)
def test_linode_gives_a_priority_for_mx_and_srv_only(rtype: str, priority: int | None) -> None:
    row = {"type": rtype, "name": "www", "target": "x.example.com", "priority": 0, "ttl_sec": 300}
    assert LinodeDNSDriver()._row_record(row, "example.com.").priority == priority


async def _imported(db: AsyncSession) -> tuple:
    user = await _user(db)
    zone = await _zone(db)
    rec = await _rec(db, zone)
    rec.priority = 0
    await db.commit()
    return user, zone, rec


@pytest.mark.parametrize("change", [{"value": "192.0.2.76"}, {"ttl": 600}])
async def test_an_edit_drops_the_stored_priority(
    client: AsyncClient, db_session: AsyncSession, change: dict
) -> None:
    user, zone, rec = await _imported(db_session)
    r = await client.put(_record_url(zone, rec), headers=_hdr(user), json=change)
    assert r.status_code == 200, r.text
    assert r.json()["priority"] is None


async def test_a_priority_the_edit_names_is_still_refused(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    user, zone, rec = await _imported(db_session)
    url = _record_url(zone, rec)
    r = await _schedule(
        client, zone, user, action="update", record_id=str(rec.id), changes={"priority": 5}
    )
    assert r.status_code == 422, r.text
    # The immediate edit last: a refused one leaves this shared session dirty.
    r = await client.put(url, headers=_hdr(user), json={"priority": 5})
    assert r.status_code == 422, r.text


async def test_a_scheduled_change_of_an_imported_record_runs(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    user, zone, rec = await _imported(db_session)
    r = await _schedule(
        client,
        zone,
        user,
        action="update",
        record_id=str(rec.id),
        changes={"value": "192.0.2.76"},
    )
    assert r.status_code == 201, r.text
    change_id = r.json()["id"]
    await _make_due(db_session, change_id)
    await scheduled_changes.run_due(db_session)
    state = await _state(db_session, change_id)
    assert state.state == "executed", state.result_message
    row = await db_session.get(DNSRecord, rec.id, populate_existing=True)
    assert (row.value, row.priority) == ("192.0.2.76", None)


async def test_what_the_run_would_refuse_is_refused_when_scheduled(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """An SRV stored without its weight and port fails any edit, so a change
    of its TTL alone is not accepted for later."""
    user = await _user(db_session)
    zone = await _zone(db_session)
    rec = await _rec(db_session, zone, name="_sip._tcp", value="sip.example.com.")
    rec.record_type = "SRV"
    rec.priority = 1
    await db_session.commit()
    r = await _schedule(
        client, zone, user, action="update", record_id=str(rec.id), changes={"ttl": 600}
    )
    assert r.status_code == 422, r.text
