"""spatiumddi#5335 — an IPAM / reservation hostname keeps the case it was typed in.

IPAM used to lower-case every hostname at the request boundary. It now keeps
the case as typed, and every DNS name derived from it (record owner, FQDN, PTR
target, drift expectation) stays lower-case, so the served zone is unchanged
and mixed case never produces a duplicate or an orphaned record.
"""

from __future__ import annotations

import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.dns_names import validate_hostname, validate_optional_hostname
from app.models.dns import DNSRecord
from app.models.ipam import IPAddress
from app.services.dns.sync_check import compute_subnet_dns_drift
from tests.test_subnet_trash_retracts_dns_1906 import (
    _address,
    _admin_headers,
    _live_records,
    _setup,
)


def test_validators_keep_case_only_when_asked() -> None:
    assert validate_hostname("WEB-01.Corp") == "web-01.corp"
    assert validate_hostname("WEB-01.Corp", preserve_case=True) == "WEB-01.Corp"
    assert validate_optional_hostname("Web1", preserve_case=True) == "Web1"
    # The legality rule is the same either way.
    with pytest.raises(ValueError):
        validate_hostname("Bad_Name", preserve_case=True)


@pytest.mark.asyncio
async def test_address_keeps_case_and_dns_stays_lower(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _admin_headers(db_session)
    _grp, _srv, zone, sid, _ = await _setup(
        client, db_session, headers, "10.181.1.0/24", None, "10.181.0.0/16"
    )
    ip_id = await _address(client, headers, sid, "10.181.1.10", "Web-01")
    got = await client.get(f"/api/v1/ipam/addresses/{ip_id}", headers=headers)
    assert got.json()["hostname"] == "Web-01"

    recs = await _live_records(db_session, zone.id)
    assert ("web-01", "A", "10.181.1.10") in recs
    ptr = (
        (await db_session.execute(select(DNSRecord.value).where(DNSRecord.record_type == "PTR")))
        .scalars()
        .all()
    )
    assert f"web-01.{zone.name.rstrip('.')}." in ptr
    assert all(v == v.lower() for v in ptr)

    # No drift: the check expects the lower-case record, not the typed spelling.
    report = await compute_subnet_dns_drift(db_session, uuid.UUID(got.json()["subnet_id"]))
    assert not report.missing and not report.mismatched and not report.stale


@pytest.mark.asyncio
async def test_rename_by_case_only_leaves_one_record_and_dupe_is_flagged(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _admin_headers(db_session)
    _grp, _srv, zone, sid, _ = await _setup(
        client, db_session, headers, "10.182.1.0/24", None, "10.182.0.0/16"
    )
    ip_id = await _address(client, headers, sid, "10.182.1.10", "web-02")
    r = await client.put(
        f"/api/v1/ipam/addresses/{ip_id}", headers=headers, json={"hostname": "WEB-02"}
    )
    assert r.status_code == 200, r.text
    assert r.json()["hostname"] == "WEB-02"
    recs = [x for x in await _live_records(db_session, zone.id) if x[1] == "A"]
    assert recs == [("web-02", "A", "10.182.1.10")]
    row = (
        (
            await db_session.execute(
                select(DNSRecord).where(DNSRecord.zone_id == zone.id, DNSRecord.record_type == "A")
            )
        )
        .scalars()
        .all()
    )
    assert len(row) == 1

    # Another address typed in a different case collides case-insensitively.
    resp = await client.post(
        f"/api/v1/ipam/subnets/{sid}/addresses",
        headers=headers,
        json={"address": "10.182.1.11", "hostname": "Web-02"},
    )
    assert resp.status_code == 409, resp.text
    assert "fqdn_collision" in resp.text
    assert (
        await db_session.execute(select(IPAddress).where(IPAddress.address == "10.182.1.11"))
    ).first() is None
