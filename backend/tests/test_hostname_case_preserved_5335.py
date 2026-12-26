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

from app.core.dns_names import (
    sanitize_hostname,
    sanitize_hostname_keep_case,
    validate_hostname,
    validate_optional_hostname,
)
from app.models.auth import User
from app.models.dhcp import DHCPStaticAssignment
from app.models.dns import DNSRecord, DNSRecordOp
from app.models.ipam import IPAddress, Subnet
from app.services.ai.operations import CreateIPAddressArgs, _hostname_from_fqdn
from app.services.dhcp.pull_leases import _apply_wire_fields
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


async def _op_count(db: AsyncSession, server_id: uuid.UUID) -> int:
    rows = await db.execute(select(DNSRecordOp.id).where(DNSRecordOp.server_id == server_id))
    return len(rows.all())


@pytest.mark.asyncio
async def test_case_only_rename_queues_no_dns_op(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _admin_headers(db_session)
    _grp, srv, _zone, sid, _ = await _setup(
        client, db_session, headers, "10.183.1.0/24", None, "10.183.0.0/16"
    )
    ip_id = await _address(client, headers, sid, "10.183.1.10", "web-03")
    before = await _op_count(db_session, srv.id)
    r = await client.put(
        f"/api/v1/ipam/addresses/{ip_id}", headers=headers, json={"hostname": "WEB-03"}
    )
    assert r.status_code == 200, r.text
    assert await _op_count(db_session, srv.id) == before


@pytest.mark.asyncio
async def test_record_published_in_another_case_is_left_alone(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """An integration name kept its case in DNS before #5335 (``sanitize_mirrored_
    hostname``). Folding the owner must not delete + recreate such a record, or
    rewrite its PTR, on the next sync."""
    headers = await _admin_headers(db_session)
    _grp, srv, zone, sid, _ = await _setup(
        client, db_session, headers, "10.184.1.0/24", None, "10.184.0.0/16"
    )
    ip_id = await _address(client, headers, sid, "10.184.1.10", "Web-04")
    zone_domain = zone.name.rstrip(".")
    recs = (
        (await db_session.execute(select(DNSRecord).where(DNSRecord.ip_address_id == ip_id)))
        .scalars()
        .all()
    )
    for rec in recs:
        if rec.record_type == "A":
            rec.name = "Web-04"
            rec.fqdn = f"Web-04.{zone_domain}"
        elif rec.record_type == "PTR":
            rec.value = f"Web-04.{zone_domain}."
    await db_session.commit()
    before = await _op_count(db_session, srv.id)

    # Any hostname edit re-runs the sync; this one is a case-only rename.
    r = await client.put(
        f"/api/v1/ipam/addresses/{ip_id}", headers=headers, json={"hostname": "WEB-04"}
    )
    assert r.status_code == 200, r.text
    assert await _op_count(db_session, srv.id) == before
    names = {
        (rtype, name, value)
        for rtype, name, value in (
            await db_session.execute(
                select(DNSRecord.record_type, DNSRecord.name, DNSRecord.value)
                .where(DNSRecord.ip_address_id == ip_id)
                .execution_options(populate_existing=True)
            )
        ).all()
    }
    assert ("A", "Web-04", "10.184.1.10") in names
    assert any(t == "PTR" and v == f"Web-04.{zone_domain}." for t, _n, v in names)


@pytest.mark.asyncio
async def test_gateway_in_another_case_is_published(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """Only the stored placeholder ``gateway`` skips its A record; ``Gateway`` is a
    name of its own, as it was for integration rows before #5335."""
    headers = await _admin_headers(db_session)
    _grp, _srv, zone, sid, _ = await _setup(
        client, db_session, headers, "10.185.1.0/24", None, "10.185.0.0/16"
    )
    await _address(client, headers, sid, "10.185.1.20", "Gateway")
    assert ("gateway", "A", "10.185.1.20") in await _live_records(db_session, zone.id)


@pytest.mark.asyncio
async def test_alias_cname_target_is_lower_case(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _admin_headers(db_session)
    _grp, _srv, zone, sid, _ = await _setup(
        client, db_session, headers, "10.186.1.0/24", None, "10.186.0.0/16"
    )
    await _address(
        client,
        headers,
        sid,
        "10.186.1.10",
        "Web-06",
        aliases=[{"name": "www6", "record_type": "CNAME"}],
    )
    assert ("www6", "CNAME", f"web-06.{zone.name.rstrip('.')}.") in await _live_records(
        db_session, zone.id
    )


@pytest.mark.asyncio
async def test_copilot_hostname_and_fqdn_in_different_case_name_one_host(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _admin_headers(db_session)
    _grp, _srv, zone, sid, _ = await _setup(
        client, db_session, headers, "10.187.1.0/24", None, "10.187.0.0/16"
    )
    subnet = await db_session.get(Subnet, uuid.UUID(sid))
    assert subnet is not None
    args = CreateIPAddressArgs(
        subnet_id=sid,
        address="10.187.1.10",
        hostname="Web-07",
        fqdn=f"web-07.{zone.name.rstrip('.')}",
    )
    user = await db_session.scalar(select(User))
    assert user is not None
    out, err = await _hostname_from_fqdn(db_session, subnet, args, user)
    assert err is None
    assert out.hostname == "Web-07"


def test_dhcp_server_poll_keeps_reservation_case() -> None:
    """A Windows reservation typed ``WEB1`` comes back from the server as ``WEB1``
    (or ``web1``); the poll must not lower-case the stored name."""
    st = DHCPStaticAssignment(hostname="WEB1", description="", client_id=None)
    changed, mirrored = _apply_wire_fields(
        st, {"hostname": "WEB1", "description": "", "client_id": None}
    )
    assert (changed, mirrored, st.hostname) == (False, False, "WEB1")
    changed, mirrored = _apply_wire_fields(
        st, {"hostname": "web1", "description": "", "client_id": None}
    )
    assert (changed, mirrored, st.hostname) == (False, False, "WEB1")
    # A real rename still lands, in the server's case.
    changed, mirrored = _apply_wire_fields(
        st, {"hostname": "DB2", "description": "", "client_id": None}
    )
    assert (changed, mirrored, st.hostname) == (True, True, "DB2")
    # A name that needs repair is folded exactly as before.
    assert sanitize_hostname_keep_case("Bad Name") == sanitize_hostname("Bad Name")
