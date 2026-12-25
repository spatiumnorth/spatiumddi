"""#6541 — a DNSSEC-signed zone on BIND9 takes no TTL over one day.

BIND holds a signed zone to its policy's ``max-zone-ttl`` (one day for every
policy the agent renders) and does not load a zone over it. Nothing looked:
signing such a zone took it off the air, and one long TTL added to a signed
zone stopped its whole server group.

Pins: signing is refused in words that name the record; every operator write
into a signed zone is refused the same way; exactly one day passes; a group
without BIND9 is not held to it; what IPAM / DHCP write themselves is written
at the limit instead of failing.
"""

from __future__ import annotations

import contextlib
import uuid
from datetime import UTC, datetime, timedelta

from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.drivers.dns.base import RecordData
from app.models.auth import User
from app.models.dns import DNSRecord, DNSServer, DNSServerGroup, DNSView, DNSZone
from app.models.ipam import IPAddress, IPBlock, IPSpace, Subnet
from app.services.ai.operations import get_operation
from app.services.dns.ddns import apply_ddns_for_lease
from app.services.dns.pull_from_server import _additive_import
from app.services.dns.signed_zone_ttl import check_flush, mirror_ttl_cap

DAY = 86400


async def _admin(db: AsyncSession) -> tuple[User, dict[str, str]]:
    user = User(
        username=f"ttl-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.test",
        display_name="TTL Admin",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    user.groups = []
    db.add(user)
    await db.flush()
    return user, {"Authorization": f"Bearer {create_access_token(str(user.id))}"}


async def _group(db: AsyncSession, driver: str = "bind9") -> DNSServerGroup:
    grp = DNSServerGroup(name=f"g-{uuid.uuid4().hex[:6]}")
    db.add(grp)
    await db.flush()
    db.add(
        DNSServer(
            group_id=grp.id,
            driver=driver,
            host="10.0.0.1",
            name=f"srv-{uuid.uuid4().hex[:6]}",
            is_primary=True,
            is_enabled=True,
        )
    )
    await db.flush()
    return grp


async def _zone(
    db: AsyncSession, grp: DNSServerGroup, *, signed: bool = False, ttl: int = 3600
) -> DNSZone:
    name = f"z{uuid.uuid4().hex[:8]}.example."
    zone = DNSZone(
        group_id=grp.id,
        name=name,
        zone_type="primary",
        kind="forward",
        primary_ns="ns1.example.",
        admin_email="admin.example.",
        ttl=ttl,
        dnssec_enabled=signed,
    )
    db.add(zone)
    await db.flush()
    return zone


async def _record(
    db: AsyncSession,
    zone: DNSZone,
    name: str = "old",
    ttl: int | None = 172800,
    **extra: object,
) -> DNSRecord:
    rec = DNSRecord(
        zone_id=zone.id,
        name=name,
        fqdn=f"{name}.{zone.name}",
        record_type="A",
        value="192.0.2.10",
        ttl=ttl,
        **extra,
    )
    db.add(rec)
    await db.flush()
    return rec


def _url(zone: DNSZone, tail: str = "") -> str:
    return f"/api/v1/dns/groups/{zone.group_id}/zones/{zone.id}{tail}"


def _refused(resp, *words: str) -> None:  # noqa: ANN001
    assert resp.status_code == 422, resp.text
    for word in ("86400", *words):
        assert word in resp.text, resp.text


async def _discard(db: AsyncSession, *objs: object) -> None:
    """Throw away what a refused request left pending: the test client shares
    the test's session, where a real request's session is closed."""
    await db.rollback()
    for obj in objs:
        await db.refresh(obj)


async def _signed(db: AsyncSession, zone: DNSZone) -> bool:
    await db.refresh(zone)
    return zone.dnssec_enabled


# ── Signing ──────────────────────────────────────────────────────────────────


async def test_sign_refused_names_the_record(client: AsyncClient, db_session: AsyncSession) -> None:
    _, headers = await _admin(db_session)
    zone = await _zone(db_session, await _group(db_session))
    await _record(db_session, zone)
    await db_session.commit()

    resp = await client.post(_url(zone, "/dnssec/sign"), headers=headers)

    _refused(resp, f"A record old.{zone.name}", "172800")
    assert not await _signed(db_session, zone)


async def test_sign_refused_for_a_record_in_a_view(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, headers = await _admin(db_session)
    grp = await _group(db_session)
    view = DNSView(group_id=grp.id, name="inside", match_clients=["any"])
    db_session.add(view)
    await db_session.flush()
    zone = await _zone(db_session, grp)
    await _record(db_session, zone, ttl=DAY + 1, view_id=view.id)
    await db_session.commit()

    _refused(await client.post(_url(zone, "/dnssec/sign"), headers=headers), str(DAY + 1))


async def test_sign_refused_for_the_zone_default(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, headers = await _admin(db_session)
    zone = await _zone(db_session, await _group(db_session), ttl=604800)
    await db_session.commit()

    _refused(await client.post(_url(zone, "/dnssec/sign"), headers=headers), "default TTL")
    _refused(await client.put(_url(zone), headers=headers, json={"dnssec_enabled": True}))
    assert not await _signed(db_session, zone)


async def test_sign_accepts_exactly_one_day(client: AsyncClient, db_session: AsyncSession) -> None:
    _, headers = await _admin(db_session)
    zone = await _zone(db_session, await _group(db_session), ttl=DAY)
    await _record(db_session, zone, ttl=DAY)
    await db_session.commit()

    resp = await client.post(_url(zone, "/dnssec/sign"), headers=headers)

    assert resp.status_code == 200, resp.text


async def test_powerdns_group_has_no_limit(client: AsyncClient, db_session: AsyncSession) -> None:
    _, headers = await _admin(db_session)
    zone = await _zone(db_session, await _group(db_session, "powerdns"), ttl=604800)
    await _record(db_session, zone)
    await db_session.commit()

    assert (await client.post(_url(zone, "/dnssec/sign"), headers=headers)).status_code == 200


async def test_resign_of_a_zone_already_over_is_refused(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """A zone signed before the rule existed (the flush check sees no flip)."""
    _, headers = await _admin(db_session)
    grp = await _group(db_session, "powerdns")
    zone = await _zone(db_session, grp, signed=True)
    await _record(db_session, zone)
    server = (
        await db_session.execute(select(DNSServer).where(DNSServer.group_id == grp.id))
    ).scalar_one()
    server.driver = "bind9"
    await db_session.commit()

    _refused(await client.post(_url(zone, "/dnssec/sign"), headers=headers), "172800")


# ── Turning it on by edit or at create ───────────────────────────────────────


async def test_patch_flag_refused_for_a_long_record(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, headers = await _admin(db_session)
    zone = await _zone(db_session, await _group(db_session))
    await _record(db_session, zone)
    await db_session.commit()

    resp = await client.put(_url(zone), headers=headers, json={"dnssec_enabled": True})

    _refused(resp, f"old.{zone.name}")
    assert not await _signed(db_session, zone)


async def test_create_signed_zone_with_long_default_refused(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, headers = await _admin(db_session)
    grp = await _group(db_session)
    await db_session.commit()
    body = {
        "name": "long.example.",
        "zone_type": "primary",
        "kind": "forward",
        "primary_ns": "ns1.example.",
        "admin_email": "admin.example.",
        "dnssec_enabled": True,
        "ttl": 172800,
    }

    url = f"/api/v1/dns/groups/{grp.id}/zones"
    _refused(await client.post(url, headers=headers, json=body))
    await _discard(db_session)
    ok = await client.post(url, headers=headers, json={**body, "ttl": DAY})
    assert ok.status_code == 201, ok.text


# ── Writes into a signed zone ────────────────────────────────────────────────


async def test_record_writes_into_a_signed_zone(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, headers = await _admin(db_session)
    zone = await _zone(db_session, await _group(db_session), signed=True)
    await db_session.commit()
    body = {"name": "a", "record_type": "A", "value": "192.0.2.1", "ttl": 172800}

    _refused(await client.post(_url(zone, "/records"), headers=headers, json=body), "a.z")
    await _discard(db_session, zone)
    created = await client.post(_url(zone, "/records"), headers=headers, json={**body, "ttl": DAY})
    assert created.status_code == 201, created.text
    rid = created.json()["id"]
    url = _url(zone, f"/records/{rid}")
    _refused(await client.put(url, headers=headers, json={"ttl": DAY + 1}))
    await _discard(db_session, zone)
    _refused(
        await client.post(
            _url(zone, "/records/bulk-create"),
            headers=headers,
            json={"records": [{**body, "name": "b"}]},
        )
    )
    await _discard(db_session, zone)
    _refused(
        await client.post(
            _url(zone, "/scheduled-changes"),
            headers=headers,
            json={
                "action": "create",
                "scheduled_at": (datetime.now(UTC) + timedelta(days=1)).isoformat(),
                "record": {**body, "name": "c"},
            },
        )
    )
    _refused(await client.put(_url(zone), headers=headers, json={"ttl": 172800}))
    await _discard(db_session, zone)
    # The SOA timers are not TTLs, and named does not hold them to the limit.
    soa = await client.put(_url(zone), headers=headers, json={"minimum": 604800, "expire": 2419200})
    assert soa.status_code == 200, soa.text

    ttls = (
        await db_session.execute(select(DNSRecord.ttl).where(DNSRecord.zone_id == zone.id))
    ).scalars()
    assert list(ttls) == [DAY]


async def test_import_leaves_the_long_rows_out_in_words(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, headers = await _admin(db_session)
    zone = await _zone(db_session, await _group(db_session), signed=True)
    await _record(db_session, zone, name="kept", ttl=300)
    await db_session.commit()
    body = {
        "zone_file": (
            "$TTL 3600\n"
            "kept 172800 IN A 192.0.2.10\n"
            "long 172800 IN A 192.0.2.11\n"
            "short 300 IN A 192.0.2.12\n"
        ),
        "conflict_strategy": "merge",
    }

    preview = await client.post(_url(zone, "/import/preview"), headers=headers, json=body)
    assert preview.status_code == 200, preview.text
    skipped = " ".join(preview.json()["skipped"])
    assert "long A" in skipped and "kept A" in skipped and "86400" in skipped, skipped
    assert [c["name"] for c in preview.json()["to_create"]] == ["short"]

    commit = await client.post(_url(zone, "/import/commit"), headers=headers, json=body)
    assert commit.status_code in (200, 201), commit.text
    rows = (
        await db_session.execute(
            select(DNSRecord.name, DNSRecord.ttl).where(DNSRecord.zone_id == zone.id)
        )
    ).all()
    assert sorted(tuple(r) for r in rows) == [("kept", 300), ("short", 300)]


async def test_copilot_proposals_are_refused_at_preview(db_session: AsyncSession) -> None:
    user, _ = await _admin(db_session)
    grp = await _group(db_session)
    signed = await _zone(db_session, grp, signed=True)
    unsigned = await _zone(db_session, grp)
    await _record(db_session, unsigned)
    await db_session.commit()

    record = get_operation("create_dns_record")
    assert record is not None
    res = await record.preview(
        db_session,
        user,
        record.args_model(
            zone_id=str(signed.id), name="x", record_type="A", value="192.0.2.1", ttl=172800
        ),
    )
    assert not res.ok and "86400" in res.detail, res.detail

    sign = get_operation("sign_zone_dnssec")
    assert sign is not None
    res = await sign.preview(
        db_session, user, sign.args_model(group_id=str(grp.id), zone_id=str(unsigned.id))
    )
    assert not res.ok and "172800" in res.detail, res.detail

    create = get_operation("create_dns_zone")
    assert create is not None
    res = await create.preview(
        db_session,
        user,
        create.args_model(
            group_id=str(grp.id), name="cp.example.", dnssec_enabled=True, ttl=172800
        ),
    )
    assert not res.ok and "86400" in res.detail, res.detail


async def test_restore_of_a_long_record_is_refused(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, headers = await _admin(db_session)
    zone = await _zone(db_session, await _group(db_session))
    rec = await _record(db_session, zone)
    await db_session.commit()
    gone = await client.delete(_url(zone, f"/records/{rec.id}"), headers=headers)
    assert gone.status_code == 204, gone.text
    signed = await client.post(_url(zone, "/dnssec/sign"), headers=headers)
    assert signed.status_code == 200, signed.text

    _refused(
        await client.post(f"/api/v1/admin/trash/dns_record/{rec.id}/restore", headers=headers),
        "172800",
    )


async def test_a_zone_already_over_the_limit_still_takes_other_changes(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, headers = await _admin(db_session)
    grp = await _group(db_session, "powerdns")
    zone = await _zone(db_session, grp, signed=True, ttl=604800)
    old = await _record(db_session, zone)
    server = (
        await db_session.execute(select(DNSServer).where(DNSServer.group_id == grp.id))
    ).scalar_one()
    server.driver = "bind9"
    await db_session.commit()

    new = await client.post(
        _url(zone, "/records"),
        headers=headers,
        json={"name": "new", "record_type": "A", "value": "192.0.2.2", "ttl": 300},
    )
    assert new.status_code == 201, new.text
    # The way out: each TTL is lowered on its own.
    fix = await client.put(_url(zone, f"/records/{old.id}"), headers=headers, json={"ttl": DAY})
    assert fix.status_code == 200, fix.text
    fix = await client.put(_url(zone), headers=headers, json={"ttl": DAY})
    assert fix.status_code == 200, fix.text


# ── Writers with nobody in front of them ─────────────────────────────────────


async def test_ddns_writes_at_the_limit_and_does_not_churn(db_session: AsyncSession) -> None:
    zone = await _zone(db_session, await _group(db_session), signed=True)
    space = IPSpace(name=f"sp-{uuid.uuid4().hex[:6]}", description="")
    db_session.add(space)
    await db_session.flush()
    block = IPBlock(space_id=space.id, network="10.91.0.0/16", name="blk")
    db_session.add(block)
    await db_session.flush()
    subnet = Subnet(
        space_id=space.id,
        block_id=block.id,
        network="10.91.1.0/24",
        name="sn",
        dns_zone_id=str(zone.id),
        dns_inherit_settings=False,
        ddns_enabled=True,
        ddns_inherit_settings=False,
        ddns_hostname_policy="client_or_generated",
        ddns_ttl=172800,
    )
    db_session.add(subnet)
    await db_session.flush()
    row = IPAddress(
        subnet_id=subnet.id,
        address="10.91.1.50",
        status="dhcp",
        mac_address="aa:bb:cc:dd:ee:01",
        auto_from_lease=True,
    )
    db_session.add(row)
    await db_session.commit()

    async def lease() -> bool:
        return await apply_ddns_for_lease(
            db_session, subnet=subnet, ipam_row=row, client_hostname="host"
        )

    assert await lease() is True
    await db_session.commit()
    ttls = (
        await db_session.execute(
            select(DNSRecord.record_type, DNSRecord.ttl).where(DNSRecord.ip_address_id == row.id)
        )
    ).all()
    # The PTR's reverse zone is not signed, so it keeps the subnet's TTL.
    assert sorted(tuple(r) for r in ttls) == [("A", DAY), ("PTR", 172800)]
    # A renewal finds nothing to do, though the subnet still says 172800.
    assert await lease() is False


async def test_a_generated_row_is_capped_not_refused(db_session: AsyncSession) -> None:
    zone = await _zone(db_session, await _group(db_session), signed=True)

    rec = await _record(db_session, zone, ttl=172800, auto_generated=True)

    assert rec.ttl == DAY


async def test_sync_with_servers_stores_a_mirrored_row_at_the_limit(
    db_session: AsyncSession,
) -> None:
    """A signed zone that is served unsigned for now can answer with a longer
    TTL; the row copied from it is stored at the limit, not refused."""
    grp = await _group(db_session)
    zone = await _zone(db_session, grp, signed=True)
    cap = await mirror_ttl_cap(db_session, zone)
    assert cap == DAY

    result = _additive_import(
        db_session,
        zone,
        [RecordData(name="far", record_type="A", value="192.0.2.77", ttl=172800)],
        set(),
        apply=True,
        relative_targets=True,
        ttl_cap=cap,
    )
    await db_session.flush()

    assert [r.ttl for r in result.created_rows] == [DAY]
    assert await mirror_ttl_cap(db_session, await _zone(db_session, grp)) is None


async def test_a_record_in_the_trash_does_not_block_signing(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, headers = await _admin(db_session)
    zone = await _zone(db_session, await _group(db_session))
    await _record(db_session, zone, deleted_at=datetime.now(UTC), deletion_batch_id=uuid.uuid4())
    await db_session.commit()

    resp = await client.post(_url(zone, "/dnssec/sign"), headers=headers)

    assert resp.status_code == 200, resp.text


# ── A zone already over the limit, and what only touches it ──────────────────


async def _over(db: AsyncSession, driver: str) -> tuple[DNSZone, DNSServer]:
    """A signed zone holding a long record in a group then turned ``bind9``:
    what an install looks like after the upgrade."""
    grp = await _group(db, "powerdns")
    zone = await _zone(db, grp, signed=True)
    await _record(db, zone)
    server = (await db.execute(select(DNSServer).where(DNSServer.group_id == grp.id))).scalar_one()
    server.driver = driver
    await db.commit()
    return zone, server


async def _move(client: AsyncClient, headers: dict[str, str], zone: DNSZone, grp: DNSServerGroup):
    return await client.post(
        _url(zone, "/move/commit"),
        headers=headers,
        json={
            "target_group_id": str(grp.id),
            "confirmation_zone_name": zone.name,
            "acknowledgements": ["dnssec_rollover"],
        },
    )


async def test_a_zone_already_over_the_limit_still_moves_between_bind9_groups(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, headers = await _admin(db_session)
    zone, _server = await _over(db_session, "bind9")
    target = await _group(db_session)
    await db_session.commit()

    moved = await _move(client, headers, zone, target)

    assert moved.status_code == 200, moved.text


async def test_a_move_that_brings_a_zone_under_the_limit_is_refused(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, headers = await _admin(db_session)
    zone, _server = await _over(db_session, "powerdns")
    target = await _group(db_session)
    await db_session.commit()

    _refused(await _move(client, headers, zone, target), "172800")


async def test_sheet_row_that_keeps_its_long_ttl_is_still_taken(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, headers = await _admin(db_session)
    zone, _server = await _over(db_session, "bind9")
    old = (
        await db_session.execute(select(DNSRecord).where(DNSRecord.zone_id == zone.id))
    ).scalar_one()
    # Only the comment of ``old`` changes; its TTL stays. The id names the row,
    # as in an exported sheet.
    sheet = (
        "id,name,type,value,ttl,comment\n"
        f"{old.id},old,A,192.0.2.10,172800,still here\n"
        ",new,A,192.0.2.98,172800,\n"
    )

    preview = await client.post(
        _url(zone, "/import/spreadsheet/preview"),
        headers=headers,
        files={"file": ("records.csv", sheet.encode(), "text/csv")},
        data={"mode": "replace"},
    )

    assert preview.status_code == 200, preview.text
    body = preview.json()
    errors = body["errors"]
    assert [e["name"] for e in errors] == ["new"], body
    assert "86400" in errors[0]["reason"], body


def test_the_flush_check_reads_the_new_set_once() -> None:
    """``Session.new`` builds a set on every read: read per record, a flush of
    5,000 records spent two seconds here."""

    class Pending:
        reads = 0
        dirty: tuple = ()
        no_autoflush = contextlib.nullcontext()

        @property
        def new(self) -> list[DNSRecord]:
            self.reads += 1
            return [DNSRecord(name=f"r{i}", ttl=300) for i in range(50)]

    session = Pending()
    check_flush(session)  # type: ignore[arg-type]

    assert session.reads == 1
