"""#4733: one chronological timeline per address.

A read-only union over the audit rows of the address and its DNS records, the
DHCP leases (active and historic) and the discovery sightings, behind
``GET /ipam/addresses/{id}/timeline`` and the ``find_ip_timeline`` MCP tool.
"""

from __future__ import annotations

import csv
import io
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from httpx import AsyncClient
from sqlalchemy import delete, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.audit import AuditLog
from app.models.dhcp import DHCPLease, DHCPLeaseHistory, DHCPScope, DHCPServer, DHCPServerGroup
from app.models.dns import DNSRecord, DNSServerGroup, DNSZone
from app.models.ipam import IPAddress, IpMacHistory, Subnet
from tests.test_ipam_subnet_scoped_grant import _make_user, _two_subnets, _user

T0 = datetime(2026, 5, 1, 12, 0, tzinfo=UTC)


def _at(minutes: int) -> datetime:
    return T0 + timedelta(minutes=minutes)


async def _addr(db: AsyncSession, subnet: Subnet, ip: str = "10.0.5.20") -> IPAddress:
    row = IPAddress(subnet_id=subnet.id, address=ip, status="allocated", hostname="h")
    db.add(row)
    await db.flush()
    return row


def _audit(rtype: str, rid: object, minutes: int, action: str = "update", **kw: object) -> AuditLog:
    return AuditLog(
        user_display_name=str(kw.pop("who", "alice")),
        action=action,
        resource_type=rtype,
        resource_id=str(rid),
        resource_display="x",
        timestamp=_at(minutes),
        row_hash="0" * 64,
        **kw,
    )


async def _zone_and_record(db: AsyncSession, ip: IPAddress) -> tuple[DNSZone, DNSRecord]:
    group = DNSServerGroup(name=f"g-{uuid.uuid4().hex[:8]}", description="")
    db.add(group)
    await db.flush()
    zone = DNSZone(
        name=f"{uuid.uuid4().hex[:6]}.test.",
        zone_type="primary",
        kind="forward",
        group_id=group.id,
        primary_ns="ns1.test.",
        admin_email="hm.test.",
    )
    db.add(zone)
    await db.flush()
    rec = DNSRecord(
        zone_id=zone.id,
        name="h",
        fqdn="h." + zone.name,
        record_type="A",
        value=str(ip.address),
        ip_address_id=ip.id,
    )
    db.add(rec)
    await db.flush()
    return zone, rec


async def _lease_rows(db: AsyncSession, subnet: Subnet, ip: str) -> None:
    group = DHCPServerGroup(name=f"dg-{uuid.uuid4().hex[:6]}")
    db.add(group)
    await db.flush()
    server = DHCPServer(
        name=f"k-{uuid.uuid4().hex[:6]}",
        driver="kea",
        host="10.0.0.1",
        port=67,
        server_group_id=group.id,
    )
    db.add(server)
    await db.flush()
    scope = DHCPScope(group_id=group.id, subnet_id=subnet.id)
    db.add(scope)
    await db.flush()
    db.add(
        DHCPLease(
            server_id=server.id,
            scope_id=scope.id,
            ip_address=ip,
            mac_address="aa:bb:cc:00:00:02",
            hostname="lease-host",
            state="active",
            starts_at=_at(30),
            last_seen_at=_at(31),
        )
    )
    db.add(
        DHCPLeaseHistory(
            server_id=server.id,
            scope_id=scope.id,
            ip_address=ip,
            mac_address="aa:bb:cc:00:00:01",
            hostname="old-host",
            started_at=_at(5),
            expired_at=_at(20),
            lease_state="released",
        )
    )
    await db.flush()


async def _seed(db: AsyncSession) -> tuple[Subnet, Subnet, IPAddress]:
    x, y, _o = await _two_subnets(db)
    ip = await _addr(db, x)
    zone, rec = await _zone_and_record(db, ip)
    del zone
    db.add_all(
        [
            _audit("ip_address", ip.id, 1, "create"),
            _audit(
                "ip_address",
                ip.id,
                10,
                changed_fields=["status"],
                old_value={"status": "available"},
                new_value={"status": "allocated"},
            ),
            _audit("dns_record", rec.id, 12, "create", who="bob"),
            # Rows of other resources never leak in.
            _audit("ip_address", uuid.uuid4(), 13),
            _audit("dns_record", uuid.uuid4(), 14),
        ]
    )
    db.add(
        IpMacHistory(
            ip_address_id=ip.id,
            mac_address="aa:bb:cc:00:00:01",
            first_seen=_at(2),
            last_seen=_at(40),
        )
    )
    ip.last_seen_at = _at(50)
    ip.last_seen_method = "ping"
    await _lease_rows(db, x, "10.0.5.20")
    await db.commit()
    return x, y, ip


async def _admin(db: AsyncSession) -> dict[str, str]:
    return await _user(db, [{"action": "*", "resource_type": "*"}])


@pytest.mark.asyncio
async def test_merges_every_source_newest_first(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    _x, _y, ip = await _seed(db_session)
    h = await _admin(db_session)
    r = await client.get(f"/api/v1/ipam/addresses/{ip.id}/timeline", headers=h)
    assert r.status_code == 200, r.text
    body = r.json()
    items = body["items"]
    stamps = [i["timestamp"] for i in items]
    assert stamps == sorted(stamps, reverse=True)
    by_source: dict[str, int] = {}
    for i in items:
        by_source[i["source"]] = by_source.get(i["source"], 0) + 1
    # 2 ipam audit rows; 1 dns; 3 dhcp (active grant + historic start + end);
    # 3 discovery (mac first, mac seen again, last-seen sighting).
    assert by_source == {"ipam": 2, "dns": 1, "dhcp": 3, "discovery": 3}
    assert sorted(body["sources_available"]) == ["dhcp", "discovery", "dns", "ipam"]
    titles = [i["title"] for i in items]
    assert "Last seen via ping" in titles
    assert any(t.startswith("Lease released") for t in titles)
    dns_item = next(i for i in items if i["source"] == "dns")
    assert dns_item["actor"] == "bob"
    assert dns_item["link"]["type"] == "dns_record"
    status_item = next(i for i in items if i["detail"].get("changed_fields") == ["status"])
    assert status_item["detail"]["new_value"] == {"status": "allocated"}


@pytest.mark.asyncio
async def test_source_and_time_filters(db_session: AsyncSession, client: AsyncClient) -> None:
    _x, _y, ip = await _seed(db_session)
    h = await _admin(db_session)
    url = f"/api/v1/ipam/addresses/{ip.id}/timeline"
    only = (await client.get(url, params={"source": "dhcp"}, headers=h)).json()["items"]
    assert {i["source"] for i in only} == {"dhcp"}
    win = (
        await client.get(
            url,
            params={"since": _at(9).isoformat(), "until": _at(31).isoformat()},
            headers=h,
        )
    ).json()["items"]
    assert all(_at(9) <= datetime.fromisoformat(i["timestamp"]) <= _at(31) for i in win)
    assert len(win) == 4  # ipam@10, dns@12, lease end@20, lease grant@30
    assert (await client.get(url, params={"source": "nope"}, headers=h)).status_code == 422
    assert (await client.get(url, params={"cursor": "junk"}, headers=h)).status_code == 422


@pytest.mark.asyncio
async def test_cursor_pages_cover_everything_once(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    _x, _y, ip = await _seed(db_session)
    # Two events with the very same timestamp must be neither repeated nor lost.
    db_session.add_all([_audit("ip_address", ip.id, 10), _audit("ip_address", ip.id, 10)])
    await db_session.commit()
    h = await _admin(db_session)
    url = f"/api/v1/ipam/addresses/{ip.id}/timeline"
    full = (await client.get(url, params={"limit": 200}, headers=h)).json()
    assert full["next_cursor"] is None
    seen: list[str] = []
    cursor: str | None = None
    pages = 0
    while True:
        params: dict[str, object] = {"limit": 3}
        if cursor:
            params["cursor"] = cursor
        page = (await client.get(url, params=params, headers=h)).json()
        assert len(page["items"]) <= 3
        seen += [i["id"] for i in page["items"]]
        pages += 1
        cursor = page["next_cursor"]
        if not cursor:
            break
    assert pages > 1
    assert seen == [i["id"] for i in full["items"]]
    assert len(seen) == len(set(seen))
    assert (await client.get(url, params={"limit": 201}, headers=h)).status_code == 422


@pytest.mark.asyncio
async def test_sources_follow_the_callers_read_permissions(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    _x, y, ip = await _seed(db_session)
    url = f"/api/v1/ipam/addresses/{ip.id}/timeline"
    # Address reader only: no DHCP, no DNS, and no audit values.
    reader = await _user(db_session, [{"action": "read", "resource_type": "ip_address"}])
    await db_session.commit()
    resp = await client.get(url, headers=reader)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["sources_available"] == ["discovery", "ipam"]
    assert {i["source"] for i in body["items"]} == {"ipam", "discovery"}
    assert all("old_value" not in i["detail"] for i in body["items"])
    asked = (await client.get(url, params={"source": "dhcp"}, headers=reader)).json()
    assert asked["items"] == []

    # Another subnet's reader cannot open it at all.
    other = await _user(
        db_session,
        [
            {"action": "admin", "resource_type": "address_set", "resource_id": str(uuid.uuid4())},
            {"action": "read", "resource_type": "subnet", "resource_id": str(y.id)},
        ],
    )
    await db_session.commit()
    assert (await client.get(url, headers=other)).status_code == 403

    # A DNS grant scoped to an unrelated zone reveals none of the records ...
    stranger = await _user(
        db_session,
        [
            {"action": "read", "resource_type": "ip_address"},
            {"action": "read", "resource_type": "dns_zone", "resource_id": str(uuid.uuid4())},
        ],
    )
    await db_session.commit()
    assert "dns" not in (await client.get(url, headers=stranger)).json()["sources_available"]

    # ... and one scoped to the record's own zone reveals them.
    rec = (await db_session.execute(select(DNSRecord))).scalars().one()
    zoned = await _user(
        db_session,
        [
            {"action": "read", "resource_type": "ip_address"},
            {"action": "read", "resource_type": "dns_zone", "resource_id": str(rec.zone_id)},
        ],
    )
    await db_session.commit()
    got = (await client.get(url, headers=zoned)).json()
    assert "dns" in got["sources_available"]
    assert [i["source"] for i in got["items"] if i["source"] == "dns"] == ["dns"]

    # Full DHCP + DNS + audit readers see everything.
    full = await _user(
        db_session,
        [
            {"action": "read", "resource_type": r}
            for r in ("ip_address", "dhcp_server", "dns_record", "audit_log")
        ],
    )
    await db_session.commit()
    body = (await client.get(url, headers=full)).json()
    assert sorted(body["sources_available"]) == ["dhcp", "discovery", "dns", "ipam"]


@pytest.mark.asyncio
async def test_unreadable_trashed_and_missing_addresses(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    _x, _y, ip = await _seed(db_session)
    nobody = await _user(db_session, [])
    await db_session.commit()
    assert (
        await client.get(f"/api/v1/ipam/addresses/{ip.id}/timeline", headers=nobody)
    ).status_code == 403
    h = await _admin(db_session)
    missing = uuid.uuid4()
    assert (
        await client.get(f"/api/v1/ipam/addresses/{missing}/timeline", headers=h)
    ).status_code == 404
    # The DNS record's audit rows survive the record being trashed.
    rec = (await db_session.execute(select(DNSRecord))).scalars().one()
    rec.deleted_at = _at(60)
    await db_session.commit()
    body = (await client.get(f"/api/v1/ipam/addresses/{ip.id}/timeline", headers=h)).json()
    assert any(i["source"] == "dns" for i in body["items"])


@pytest.mark.asyncio
async def test_lease_on_another_subnet_is_not_this_addresses(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    x, y, _o = await _two_subnets(db_session)
    ip = await _addr(db_session, x, "10.0.5.30")
    await _lease_rows(db_session, y, "10.0.5.30")
    await db_session.commit()
    h = await _admin(db_session)
    body = (await client.get(f"/api/v1/ipam/addresses/{ip.id}/timeline", headers=h)).json()
    assert not [i for i in body["items"] if i["source"] == "dhcp"]


@pytest.mark.asyncio
async def test_export_csv_and_json(db_session: AsyncSession, client: AsyncClient) -> None:
    _x, _y, ip = await _seed(db_session)
    ip.hostname = "h"
    db_session.add(_audit("ip_address", ip.id, 70, who="=cmd|' /C calc'!A0"))
    await db_session.commit()
    h = await _admin(db_session)
    base = f"/api/v1/ipam/addresses/{ip.id}/timeline/export"
    r = await client.get(base, headers=h)
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/csv")
    assert "attachment" in r.headers["content-disposition"]
    rows = list(csv.reader(io.StringIO(r.text)))
    assert rows[0] == ["timestamp", "source", "kind", "title", "actor", "detail"]
    assert len(rows) == 1 + 10
    assert rows[1][4].startswith("'=")  # a formula in an actor name is defused
    j = await client.get(base, params={"format": "json", "source": "dns"}, headers=h)
    assert j.status_code == 200
    assert [e["source"] for e in j.json()] == ["dns"]
    nobody = await _user(db_session, [])
    await db_session.commit()
    assert (await client.get(base, headers=nobody)).status_code == 403


@pytest.mark.asyncio
async def test_find_ip_timeline_tool(db_session: AsyncSession) -> None:
    from app.services.ai.tools.ipam import FindIPTimelineArgs, find_ip_timeline

    _x, _y, ip = await _seed(db_session)
    admin = await _make_user(db_session, [{"action": "*", "resource_type": "*"}])
    await db_session.refresh(admin, ["groups"])
    out = await find_ip_timeline(db_session, admin, FindIPTimelineArgs(address="10.0.5.20"))
    assert out["address_id"] == str(ip.id)
    assert {e["source"] for e in out["events"]} == {"ipam", "dns", "dhcp", "discovery"}
    err = await find_ip_timeline(db_session, admin, FindIPTimelineArgs(address="10.9.9.9"))
    assert "error" in err
    bad = await find_ip_timeline(
        db_session, admin, FindIPTimelineArgs(address_id=str(ip.id), sources=["x"])
    )
    assert "error" in bad


def test_find_ip_timeline_is_registered_default_enabled() -> None:
    import app.services.ai.tools.ipam  # noqa: F401
    from app.services.ai.tools.base import REGISTRY

    tool = REGISTRY.get("find_ip_timeline")
    assert tool is not None
    assert tool.default_enabled is True and tool.writes is False


@pytest.mark.asyncio
async def test_audit_values_are_redacted_like_the_audit_viewer(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    """A credential-shaped key in a stored payload is not echoed (#2009)."""
    _x, _y, ip = await _seed(db_session)
    db_session.add(
        _audit(
            "ip_address",
            ip.id,
            60,
            new_value={"status": "allocated", "api_token": "s3cr3t-value", "tsig_key": "abc"},
        )
    )
    await db_session.commit()
    hdr = await _admin(db_session)
    body = (
        await client.get(
            f"/api/v1/ipam/addresses/{ip.id}/timeline", params={"source": "ipam"}, headers=hdr
        )
    ).json()
    newest = body["items"][0]["detail"]["new_value"]
    assert newest["status"] == "allocated"
    assert "s3cr3t-value" not in str(body) and "abc" != newest.get("tsig_key")


@pytest.mark.asyncio
async def test_equal_timestamps_across_sources_page_without_loss(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    """Page size 1 over events sharing one timestamp: each exactly once."""
    x, _y, _o = await _two_subnets(db_session)
    ip = await _addr(db_session, x, "10.0.5.77")
    _z, rec = await _zone_and_record(db_session, ip)
    db_session.add_all(
        [
            _audit("ip_address", ip.id, 5, "create"),
            _audit("ip_address", ip.id, 5, "update"),
            _audit("dns_record", rec.id, 5, "create"),
            IpMacHistory(
                ip_address_id=ip.id,
                mac_address="aa:bb:cc:00:00:09",
                first_seen=_at(5),
                last_seen=_at(5),
            ),
        ]
    )
    await db_session.commit()
    hdr = await _admin(db_session)
    url = f"/api/v1/ipam/addresses/{ip.id}/timeline"
    seen: list[str] = []
    cursor = None
    for _ in range(10):
        params: dict[str, object] = {"limit": 1}
        if cursor:
            params["cursor"] = cursor
        page = (await client.get(url, params=params, headers=hdr)).json()
        seen += [i["id"] for i in page["items"]]
        cursor = page["next_cursor"]
        if not cursor:
            break
    assert len(seen) == 4 and len(set(seen)) == 4


async def _timeline(
    client: AsyncClient, ip_id: object, hdr: dict[str, str], **params: object
) -> list[dict]:
    r = await client.get(f"/api/v1/ipam/addresses/{ip_id}/timeline", params=params, headers=hdr)
    assert r.status_code == 200, r.text
    return r.json()["items"]


@pytest.mark.asyncio
async def test_record_published_by_ipam_is_a_dns_event(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    """The publish path writes no ``dns_record`` audit row, so the publication
    and a later rename come from the record itself."""
    x, _y, _o = await _two_subnets(db_session)
    group = DNSServerGroup(name=f"g-{uuid.uuid4().hex[:8]}", description="")
    db_session.add(group)
    await db_session.flush()
    zone = DNSZone(
        name="pub4733.test.",
        zone_type="primary",
        kind="forward",
        group_id=group.id,
        primary_ns="ns1.test.",
        admin_email="hm.test.",
    )
    db_session.add(zone)
    await db_session.flush()
    x.dns_zone_id = str(zone.id)
    x.dns_inherit_settings = False
    await db_session.commit()
    hdr = await _admin(db_session)
    made = await client.post(
        f"/api/v1/ipam/subnets/{x.id}/addresses",
        json={"address": "10.0.5.40", "hostname": "first"},
        headers=hdr,
    )
    assert made.status_code == 201, made.text
    ip_id = made.json()["id"]

    dns = await _timeline(client, ip_id, hdr, source="dns")
    published = [e for e in dns if e["kind"] == "record_published"]
    assert "DNS record published: A first.pub4733.test → 10.0.5.40" in [
        e["title"] for e in published
    ]
    assert all(e["link"]["type"] == "dns_record" for e in published)
    assert not [e for e in dns if e["kind"] != "record_published"]

    # The same events in the export and the tool.
    exported = await client.get(
        f"/api/v1/ipam/addresses/{ip_id}/timeline/export",
        params={"format": "json", "source": "dns"},
        headers=hdr,
    )
    assert [e["id"] for e in exported.json()] == [e["id"] for e in dns]

    # A user without DNS read sees nothing of it.
    reader = await _user(db_session, [{"action": "read", "resource_type": "ip_address"}])
    await db_session.commit()
    assert not [e for e in await _timeline(client, ip_id, reader) if e["source"] == "dns"]

    await _backdate_records(db_session, uuid.UUID(ip_id))
    renamed = await client.put(
        f"/api/v1/ipam/addresses/{ip_id}", json={"hostname": "second"}, headers=hdr
    )
    assert renamed.status_code == 200, renamed.text
    titles = [e["title"] for e in await _timeline(client, ip_id, hdr, source="dns")]
    assert "DNS record published (now A second.pub4733.test → 10.0.5.40)" in titles
    assert "DNS record last changed, now A second.pub4733.test → 10.0.5.40" in titles


async def _backdate_records(db: AsyncSession, ip_id: uuid.UUID) -> None:
    await db.execute(
        update(DNSRecord)
        .where(DNSRecord.ip_address_id == ip_id)
        .values(created_at=_at(1), modified_at=_at(1))
    )
    await db.commit()


async def _linked(db: AsyncSession) -> tuple[IPAddress, DNSRecord]:
    x, _y, _o = await _two_subnets(db)
    ip = await _addr(db, x, "10.0.5.41")
    _zone, rec = await _zone_and_record(db, ip)
    rec.created_at = rec.modified_at = _at(1)
    await db.commit()
    return ip, rec


async def _set_times(db: AsyncSession, rec: DNSRecord, **values: object) -> None:
    await db.execute(update(DNSRecord).where(DNSRecord.id == rec.id).values(**values))
    await db.commit()


@pytest.mark.asyncio
async def test_derived_record_events_never_repeat_an_audit_row(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    ip, rec = await _linked(db_session)
    hdr = await _admin(db_session)

    async def kinds() -> list[str]:
        return [e["kind"] for e in await _timeline(client, ip.id, hdr, source="dns")]

    assert await kinds() == ["record_published"]

    # Changed with no audit row, then with one stamped moments after the write.
    await _set_times(db_session, rec, modified_at=_at(10))
    assert await kinds() == ["record_changed", "record_published"]
    edit = _audit("dns_record", rec.id, 10)
    edit.timestamp = _at(10) + timedelta(seconds=2)
    db_session.add(edit)
    await db_session.commit()
    assert await kinds() == ["update", "record_published"]

    # Trashed (a zone delete writes no per-record row) ...
    await _set_times(db_session, rec, deleted_at=_at(30), modified_at=_at(30))
    assert await kinds() == ["record_trashed", "update", "record_published"]
    # ... and by a delete that did audit the record.
    db_session.add(_audit("dns_record", rec.id, 30, "delete"))
    await db_session.commit()
    assert await kinds() == ["delete", "update", "record_published"]

    # A creation that has its audit row is reported once, by that row.
    db_session.add(_audit("dns_record", rec.id, 1, "create"))
    await db_session.commit()
    assert await kinds() == ["delete", "update", "create"]

    # Purged: the record is gone and nothing is derived from it.
    await db_session.execute(delete(DNSRecord).where(DNSRecord.id == rec.id))
    await db_session.commit()
    assert await kinds() == []


async def _one_lease(
    db: AsyncSession, state: str, ends: int, seen: int, ip_text: str = "10.0.5.42"
) -> tuple[IPAddress, DHCPLease]:
    x, _y, _o = await _two_subnets(db)
    ip = await _addr(db, x, ip_text)
    group = DHCPServerGroup(name=f"dg-{uuid.uuid4().hex[:6]}")
    db.add(group)
    await db.flush()
    server = DHCPServer(
        name=f"k-{uuid.uuid4().hex[:6]}",
        driver="kea",
        host="10.0.0.1",
        port=67,
        server_group_id=group.id,
    )
    db.add(server)
    await db.flush()
    lease = DHCPLease(
        server_id=server.id,
        ip_address=ip_text,
        mac_address="aa:bb:cc:00:00:07",
        state=state,
        starts_at=_at(5),
        ends_at=_at(ends),
        last_seen_at=_at(seen),
    )
    db.add(lease)
    await db.commit()
    return ip, lease


@pytest.mark.asyncio
@pytest.mark.parametrize("state", ["released", "expired", "declined"])
async def test_ended_current_lease_has_its_own_event(
    db_session: AsyncSession, client: AsyncClient, state: str
) -> None:
    ip, lease = await _one_lease(db_session, state, ends=20, seen=25)
    hdr = await _admin(db_session)
    items = await _timeline(client, ip.id, hdr, source="dhcp")
    assert [(e["kind"], datetime.fromisoformat(e["timestamp"])) for e in items] == [
        ("lease_ended", _at(20)),
        ("lease_granted", _at(5)),
    ]
    assert items[0]["title"] == f"Lease {state} (aa:bb:cc:00:00:07)"
    window = await _timeline(
        client, ip.id, hdr, since=_at(19).isoformat(), until=_at(21).isoformat(), source="dhcp"
    )
    assert [e["kind"] for e in window] == ["lease_ended"]

    # History later holds the same lease: it is told once, from history.
    db_session.add(
        DHCPLeaseHistory(
            server_id=lease.server_id,
            ip_address="10.0.5.42",
            mac_address="aa:bb:cc:00:00:07",
            started_at=_at(5),
            expired_at=_at(21),
            lease_state="expired",
        )
    )
    await db_session.commit()
    items = await _timeline(client, ip.id, hdr, source="dhcp")
    assert [(e["kind"], e["id"].split(":")[0]) for e in items] == [
        ("lease_ended", "lease_end"),
        ("lease_granted", "lease_start"),
    ]


@pytest.mark.asyncio
async def test_release_reported_before_the_lease_end_time(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    ip, _lease = await _one_lease(db_session, "released", ends=600, seen=25)
    hdr = await _admin(db_session)
    newest = (await _timeline(client, ip.id, hdr, source="dhcp"))[0]
    assert datetime.fromisoformat(newest["timestamp"]) == _at(25)


@pytest.mark.asyncio
async def test_derived_and_audit_events_sharing_a_time_page_once(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    ip, _lease = await _one_lease(db_session, "released", ends=5, seen=5)
    _z, rec = await _zone_and_record(db_session, ip)
    _z2, rec2 = await _zone_and_record(db_session, ip)
    await _set_times(db_session, rec, created_at=_at(5), modified_at=_at(5))
    await _set_times(db_session, rec2, created_at=_at(5), modified_at=_at(5), deleted_at=_at(5))
    db_session.add_all(
        [_audit("ip_address", ip.id, 5, "create"), _audit("ip_address", ip.id, 5, "update")]
    )
    await db_session.commit()
    hdr = await _admin(db_session)
    full = [e["id"] for e in await _timeline(client, ip.id, hdr, limit=200)]
    # 2 audit rows, lease grant + end, 2 publications, 1 trashing.
    assert len(full) == 7
    url = f"/api/v1/ipam/addresses/{ip.id}/timeline"
    seen: list[str] = []
    cursor = None
    for _ in range(10):
        params: dict[str, object] = {"limit": 1}
        if cursor:
            params["cursor"] = cursor
        page = (await client.get(url, params=params, headers=hdr)).json()
        seen += [i["id"] for i in page["items"]]
        cursor = page["next_cursor"]
        if not cursor:
            break
    assert seen == full

    # A time without an offset is UTC, for derived events too.
    naive = _at(5).replace(tzinfo=None).isoformat()
    assert [e["id"] for e in await _timeline(client, ip.id, hdr, since=naive, until=naive)] == full
