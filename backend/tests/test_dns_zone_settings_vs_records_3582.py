"""A zone's ``check-names`` / ``max-records-per-type`` against stored records (#3582).

Tightening either setting on a zone that already holds what the old value let in
used to answer 200; named keeps serving what it has loaded and refuses the zone
at its next start (SERVFAIL, and the agent quarantines the server's config). The
save is refused, and so is every other way the two can meet: Trash restore,
imports, delegation, zone move, IPAM sync, aliases and DNS pools.
"""

from __future__ import annotations

import time
import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy import insert, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.audit import AuditLog
from app.models.dns import DNSPool, DNSPoolMember, DNSRecord, DNSView, DNSZone
from app.services.dns.pool_apply import apply_pool_state
from tests.test_dns_zone_check_names_max_records_3582 import (
    _admin,
    _fill,
    _group,
    _records_url,
    _zone,
    _zone_url,
)
from tests.test_subnet_trash_retracts_dns_1906 import _bound_subnet, _space_block


def _rec(zone: DNSZone, name: str, rtype: str, value: str, **kw: object) -> DNSRecord:
    return DNSRecord(
        zone_id=zone.id,
        name=name,
        fqdn=f"{name}.{zone.name}",
        record_type=rtype,
        value=value,
        **kw,
    )


async def _live(db: AsyncSession, zone: DNSZone) -> list[tuple[str, str]]:
    rows = await db.execute(
        select(DNSRecord.name, DNSRecord.record_type).where(DNSRecord.zone_id == zone.id)
    )
    return sorted((n, t) for n, t in rows.all())


# ── the save ────────────────────────────────────────────────────────────────


@pytest.mark.parametrize("old", ["warn", "ignore"])
@pytest.mark.parametrize("new", [None, "fail"])
async def test_tightening_check_names_past_stored_names_is_refused(
    client: AsyncClient, db_session: AsyncSession, old: str, new: str | None
) -> None:
    headers = await _admin(db_session)
    zone = await _zone(db_session, await _group(db_session), check_names=old)
    db_session.add_all([_rec(zone, f"bad_{i}", "A", f"192.0.2.{i + 1}") for i in range(7)])
    db_session.add(_rec(zone, "@", "MX", "mail_1.example.org.", priority=10))
    db_session.add(_rec(zone, "_sip._tcp", "TXT", "fine"))
    await db_session.commit()

    r = await client.put(_zone_url(zone), headers=headers, json={"check_names": new})
    assert r.status_code == 422, r.text
    detail = r.json()["detail"]
    assert "8 record(s)" in detail and "bad_0 A 192.0.2.2" not in detail
    assert "bad_0 A 192.0.2.1" in detail and "and 3 more" in detail
    assert "_sip._tcp" not in detail
    await db_session.refresh(zone)
    assert zone.check_names == old


async def test_names_cleaned_up_then_the_setting_can_be_tightened(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _admin(db_session)
    zone = await _zone(db_session, await _group(db_session), check_names="ignore")
    db_session.add_all([_rec(zone, "ok", "A", "192.0.2.1"), _rec(zone, "_x", "TXT", "t")])
    await db_session.commit()
    r = await client.put(_zone_url(zone), headers=headers, json={"check_names": None})
    assert r.status_code == 200, r.text


@pytest.mark.parametrize(
    ("old", "held", "new", "refused"),
    [
        (None, 4, 3, True),
        (None, 3, 3, False),
        (200, 101, None, True),  # back to BIND's default of 100
        (0, 101, 100, True),  # unlimited to a limit
        (None, 4, 0, False),
        (3, 2, 2, False),
    ],
)
async def test_lowering_the_limit_below_what_a_name_holds_is_refused(
    client: AsyncClient,
    db_session: AsyncSession,
    old: int | None,
    held: int,
    new: int | None,
    refused: bool,
) -> None:
    headers = await _admin(db_session)
    zone = await _zone(db_session, await _group(db_session), max_records_per_type=old)
    db_session.add_all(_fill(zone, held))
    await db_session.commit()
    r = await client.put(_zone_url(zone), headers=headers, json={"max_records_per_type": new})
    assert r.status_code == (422 if refused else 200), r.text
    if refused:
        assert f"big has {held} A records" in r.json()["detail"]
        assert f"to {held} or more" in r.json()["detail"]


async def test_the_limit_is_counted_per_view(client: AsyncClient, db_session: AsyncSession) -> None:
    headers = await _admin(db_session)
    group = await _group(db_session)
    views = [DNSView(group_id=group.id, name=n) for n in ("in", "out")]
    db_session.add_all(views)
    zone = await _zone(db_session, group)
    rows = _fill(zone, 6)
    for i, row in enumerate(rows):
        row.view_id = views[i % 2].id  # 3 in each view
    db_session.add_all(rows)
    await db_session.commit()
    r = await client.put(_zone_url(zone), headers=headers, json={"max_records_per_type": 3})
    assert r.status_code == 200, r.text
    db_session.add(_rec(zone, "big", "A", "192.0.2.9"))  # shared: every view
    await db_session.commit()
    r = await client.put(_zone_url(zone), headers=headers, json={"max_records_per_type": 2})
    assert r.status_code == 422 and "big has 4 A records" in r.json()["detail"], r.text


async def test_a_zone_already_breaking_its_setting_can_still_be_edited(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _admin(db_session)
    zone = await _zone(db_session, await _group(db_session), max_records_per_type=3)
    db_session.add_all([*_fill(zone, 5), _rec(zone, "bad_name", "A", "192.0.2.1")])
    await db_session.commit()
    r = await client.put(
        _zone_url(zone),
        headers=headers,
        json={"ttl": 600, "check_names": None, "max_records_per_type": 3},
    )
    assert r.status_code == 200, r.text
    r = await client.put(_zone_url(zone), headers=headers, json={"max_records_per_type": 10})
    assert r.status_code == 200, r.text


async def test_a_group_without_bind9_has_neither_setting(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _admin(db_session)
    zone = await _zone(db_session, await _group(db_session, "powerdns"))
    db_session.add_all(_fill(zone, 100))
    await db_session.commit()
    r = await client.post(
        _records_url(zone),
        headers=headers,
        json={"name": "big", "record_type": "A", "value": "192.0.2.200"},
    )
    assert r.status_code == 201, r.text


async def test_the_default_zone_refusal_names_the_setting(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _admin(db_session)
    zone = await _zone(db_session, await _group(db_session))
    await db_session.commit()
    r = await client.post(
        _records_url(zone),
        headers=headers,
        json={"name": "bad_name", "record_type": "A", "value": "192.0.2.1"},
    )
    assert r.status_code == 422 and "check_names" in r.json()["detail"], r.text


async def test_a_large_zone_is_judged_quickly(db_session: AsyncSession) -> None:
    from app.services.dns.record_limits import zone_settings_refusal

    zone = await _zone(db_session, await _group(db_session), check_names="ignore")
    rows = [
        {
            "zone_id": zone.id,
            "name": f"h{i}",
            "fqdn": f"h{i}.{zone.name}",
            "record_type": "A",
            "value": f"10.{i >> 16}.{(i >> 8) & 255}.{i & 255}",
        }
        for i in range(100_000)
    ]
    for start in range(0, len(rows), 5000):
        await db_session.execute(insert(DNSRecord), rows[start : start + 5000])
    await db_session.commit()
    started = time.perf_counter()
    refusal = await zone_settings_refusal(
        db_session, zone, {"check_names": None, "max_records_per_type": 5}
    )
    elapsed = time.perf_counter() - started
    print(f"\n100k records judged in {elapsed:.2f}s")
    assert refusal is None
    assert elapsed < 30


# ── the records meet the setting another way ────────────────────────────────


async def test_restore_from_trash_meets_the_tightened_setting(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _admin(db_session)
    group = await _group(db_session)
    zone = await _zone(db_session, group, check_names="ignore")
    bad = _rec(zone, "bad_name", "A", "192.0.2.1")
    full = _fill(zone, 4)
    db_session.add_all([bad, *full])
    await db_session.commit()
    extra = full[0]
    for row in (bad, extra):
        r = await client.delete(f"{_records_url(zone)}/{row.id}", headers=headers)
        assert r.status_code == 204, r.text
    r = await client.put(
        _zone_url(zone), headers=headers, json={"check_names": None, "max_records_per_type": 3}
    )
    assert r.status_code == 200, r.text  # neither record is live

    for row, needle in ((bad, "check_names"), (extra, "4 A records")):
        r = await client.post(f"/api/v1/admin/trash/dns_record/{row.id}/restore", headers=headers)
        assert r.status_code == 409 and needle in r.text, r.text
    assert await _live(db_session, zone) == [("big", "A")] * 3


async def test_a_batch_restore_takes_only_what_fits(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _admin(db_session)
    zone = await _zone(db_session, await _group(db_session))
    rows = _fill(zone, 5)
    db_session.add_all(rows)
    await db_session.commit()
    ids = [str(r.id) for r in rows]
    r = await client.post(
        f"{_records_url(zone)}/bulk-delete", headers=headers, json={"record_ids": ids}
    )
    assert r.status_code == 200, r.text
    r = await client.put(_zone_url(zone), headers=headers, json={"max_records_per_type": 3})
    assert r.status_code == 200, r.text
    r = await client.post(
        f"/api/v1/admin/trash/dns_record/{ids[0]}/restore?skip_conflicts=true", headers=headers
    )
    assert r.status_code == 200, r.text
    assert await _live(db_session, zone) == [("big", "A")] * 3


async def test_a_zone_restored_whole_keeps_its_own_settings(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _admin(db_session)
    zone = await _zone(db_session, await _group(db_session), check_names="warn")
    db_session.add(_rec(zone, "bad_name", "A", "192.0.2.1"))
    await db_session.commit()
    r = await client.delete(_zone_url(zone), headers=headers)
    assert r.status_code == 204, r.text
    r = await client.post(f"/api/v1/admin/trash/dns_zone/{zone.id}/restore", headers=headers)
    assert r.status_code == 200, r.text


async def test_zone_file_import_stops_at_the_limit(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _admin(db_session)
    zone = await _zone(db_session, await _group(db_session), max_records_per_type=2)
    await db_session.commit()
    body = "".join(f"rr 300 IN A 192.0.2.{i}\n" for i in range(1, 4))
    r = await client.post(
        f"{_zone_url(zone)}/import/commit", headers=headers, json={"zone_file": body}
    )
    assert r.status_code == 422 and "rr has 3 A records" in r.json()["detail"], r.text
    await db_session.rollback()  # the request's own session does this
    await db_session.refresh(zone)
    assert await _live(db_session, zone) == []


async def test_spreadsheet_import_stops_at_the_limit(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _admin(db_session)
    zone = await _zone(db_session, await _group(db_session), max_records_per_type=2)
    await db_session.commit()
    sheet = "name,type,value\n" + "".join(f"rr,A,192.0.2.{i}\n" for i in range(1, 4))
    r = await client.post(
        f"{_zone_url(zone)}/import/spreadsheet/commit",
        headers=headers,
        files={"file": ("r.csv", sheet, "text/csv")},
        data={"mode": "merge"},
    )
    assert r.status_code == 422 and "rr has 3 A records" in r.json()["detail"], r.text
    await db_session.rollback()  # the request's own session does this
    await db_session.refresh(zone)
    assert await _live(db_session, zone) == []


async def test_server_import_skips_records_past_the_default(db_session: AsyncSession) -> None:
    from datetime import UTC, datetime

    from app.services.dns_import.canonical import ImportedRecord, ImportedZone
    from app.services.dns_import.commit import _build_records_for_zone

    zone = await _zone(db_session, await _group(db_session))
    parsed = ImportedZone(
        name=zone.name,
        zone_type="primary",
        kind="forward",
        soa=None,
        records=[
            ImportedRecord(name="rr", record_type="A", value=f"192.0.2.{i}", ttl=300)
            for i in range(1, 103)
        ],
    )
    rows, skipped = await _build_records_for_zone(
        db_session,
        zone_id=zone.id,
        zone_fqdn=zone.name,
        parsed=parsed,
        source="bind9",
        now=datetime.now(UTC),
        record_limit=100,
    )
    assert len(rows) == 100 and len(skipped) == 2 and "max_records_per_type" in skipped[0]


async def test_a_move_that_merges_views_is_refused(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _admin(db_session)
    src, dst = await _group(db_session), await _group(db_session)
    views = [DNSView(group_id=src.id, name=n) for n in ("in", "out")]
    db_session.add_all(views)
    zone = await _zone(db_session, src, max_records_per_type=3)
    rows = _fill(zone, 4)
    for i, row in enumerate(rows):
        row.view_id = views[i % 2].id
    db_session.add_all(rows)
    await db_session.commit()
    r = await client.post(
        f"{_zone_url(zone)}/move/preview", headers=headers, json={"target_group_id": str(dst.id)}
    )
    assert r.status_code == 200, r.text
    assert "would hold 4 A records" in (r.json()["views_refusal"] or "")
    r = await client.post(
        f"{_zone_url(zone)}/move/commit",
        headers=headers,
        json={
            "target_group_id": str(dst.id),
            "confirmation_zone_name": zone.name,
            "acknowledgements": ["view_widening"],
        },
    )
    assert r.status_code == 422 and "would hold 4 A records" in r.text, r.text


async def test_ipam_sync_leaves_a_full_name_alone(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _admin(db_session)
    group = await _group(db_session)
    zone = await _zone(db_session, group, max_records_per_type=2)
    space, block = await _space_block(db_session, "10.77.0.0/16")
    await db_session.commit()
    sid = await _bound_subnet(client, headers, space, block, "10.77.1.0/24", group, zone)
    url = f"/api/v1/ipam/subnets/{sid}/addresses"
    for i in (10, 11):
        r = await client.post(
            url,
            headers=headers,
            json={"address": f"10.77.1.{i}", "hostname": "same", "force": True},
        )
        assert r.status_code == 201, r.text
    r = await client.post(
        url, headers=headers, json={"address": "10.77.1.12", "hostname": "same", "force": True}
    )
    assert r.status_code == 422 and "3 A records" in r.text, r.text
    assert (await _live(db_session, zone)).count(("same", "A")) == 2
    # The two that have their record keep it through another sync.
    r = await client.post(url, headers=headers, json={"address": "10.77.1.13", "hostname": "other"})
    assert r.status_code == 201, r.text
    r = await client.put(
        f"/api/v1/ipam/addresses/{r.json()['id']}",
        headers=headers,
        json={"hostname": "same", "force": True},
    )
    assert r.status_code == 422, r.text


async def test_ipam_background_sync_skips_instead_of_failing(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    from app.api.v1.ipam.router import _sync_dns_record
    from app.models.ipam import IPAddress, Subnet

    headers = await _admin(db_session)
    group = await _group(db_session)
    zone = await _zone(db_session, group, max_records_per_type=2)
    db_session.add_all(_fill(zone, 2, name="android"))
    space, block = await _space_block(db_session, "10.78.0.0/16")
    await db_session.commit()
    sid = await _bound_subnet(client, headers, space, block, "10.78.1.0/24", group, zone)
    subnet = await db_session.get(Subnet, uuid.UUID(sid))
    ip = IPAddress(subnet_id=subnet.id, address="10.78.1.10", hostname="android", status="dhcp")
    db_session.add(ip)
    await db_session.flush()
    await _sync_dns_record(db_session, ip, subnet, action="create")
    await db_session.flush()
    assert (await _live(db_session, zone)).count(("android", "A")) == 2


async def test_a_pool_renders_only_up_to_the_limit_and_follows_check_names(
    db_session: AsyncSession,
) -> None:
    group = await _group(db_session)
    zone = await _zone(db_session, group, max_records_per_type=2, check_names="ignore")
    pool = DNSPool(
        group_id=group.id,
        zone_id=zone.id,
        name="p",
        record_name="web_1",
        record_type="A",
        ttl=30,
        enabled=True,
    )
    db_session.add(pool)
    await db_session.flush()
    for i in (1, 2, 3, 4):
        db_session.add(
            DNSPoolMember(
                pool_id=pool.id, address=f"192.0.2.{i}", enabled=True, last_check_state="healthy"
            )
        )
    await db_session.flush()
    await db_session.refresh(pool, ["members"])
    result = await apply_pool_state(db_session, pool)
    assert result["created"] == 2
    assert await _live(db_session, zone) == [("web_1", "A")] * 2
    await db_session.flush()
    skipped = (
        await db_session.execute(
            select(AuditLog.error_detail).where(AuditLog.action == "dns.pool.render_skipped")
        )
    ).scalar_one()
    # One row a day per pool, so it names every member that is left out.
    served = set(
        (await db_session.execute(select(DNSRecord.value).where(DNSRecord.zone_id == zone.id)))
        .scalars()
        .all()
    )
    out = [m.address for m in pool.members if m.address not in served]
    assert len(out) == 2
    assert f"renders no record for members {', '.join(out)}: " in skipped
