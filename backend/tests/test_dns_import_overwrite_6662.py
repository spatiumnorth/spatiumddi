"""#6662 — Overwrite brings an existing zone up to date in place.

It used to delete the zone and create a new one of the same name, which took
the zone off its subnets and deleted the records IPAM and others had put there.
"""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.audit import AuditLog
from app.models.dns import (
    DNSPool,
    DNSRecord,
    DNSRecordOp,
    DNSServer,
    DNSServerGroup,
    DNSView,
    DNSZone,
)
from app.models.ipam import IPBlock, IPSpace, Subnet

from .test_dns_import import _build_tar, _make_admin, _make_group

_NAMED = 'zone "corp.example" { type primary; file "db.corp"; };\n'


def _zone_file(*lines: str, ttl: int = 3600, serial: int = 1) -> str:
    head = (
        f"$TTL {ttl}\n@ IN SOA ns1 hostmaster ( {serial} 3600 900 604800 300 )\n"
        "@ IN NS ns1\nns1 IN A 192.0.2.53\n"
    )
    return head + "".join(line + "\n" for line in lines)


async def _preview(
    client: AsyncClient, headers: dict, group: uuid.UUID, zone_file: str | None, named: str = _NAMED
) -> dict[str, Any]:
    members = [("named.conf", named)]
    if zone_file is not None:
        members.append(("db.corp", zone_file))
    resp = await client.post(
        "/api/v1/dns/import/bind9/preview",
        headers=headers,
        files={"file": ("bind.tar.gz", _build_tar(members), "application/gzip")},
        data={"target_group_id": str(group)},
    )
    assert resp.status_code == 200, resp.text
    return resp.json()


async def _commit(
    client: AsyncClient, headers: dict, group: uuid.UUID, plan: dict, action: str | None = None
) -> dict[str, Any]:
    actions = {"corp.example.": {"action": action, "rename_to": None}} if action else {}
    resp = await client.post(
        "/api/v1/dns/import/bind9/commit",
        headers=headers,
        json={"target_group_id": str(group), "plan": plan, "conflict_actions": actions},
    )
    assert resp.status_code == 200, resp.text
    return resp.json()["zones"][0]


async def _records(db: AsyncSession, zone_id: uuid.UUID) -> dict[tuple[str, str, str], DNSRecord]:
    db.expire_all()
    rows = (await db.execute(select(DNSRecord).where(DNSRecord.zone_id == zone_id))).scalars().all()
    return {(r.name, r.record_type, r.value): r for r in rows}


async def _seed(
    db: AsyncSession, client: AsyncClient, *lines: str
) -> tuple[dict, uuid.UUID, uuid.UUID]:
    """An imported ``corp.example.`` in a BIND9 group."""
    _, token = await _make_admin(db)
    group = await _make_group(db)
    db.add(
        DNSServer(group_id=group.id, name="ns1", driver="bind9", host="192.0.2.53", is_primary=True)
    )
    group_id = group.id
    await db.commit()
    headers = {"Authorization": f"Bearer {token}"}
    plan = await _preview(client, headers, group_id, _zone_file(*lines))
    created = await _commit(client, headers, group_id, plan)
    assert created["action_taken"] == "created", created
    return headers, group_id, uuid.UUID(created["zone_id"])


@pytest.mark.asyncio
async def test_overwrite_keeps_the_zone_and_what_hangs_on_it(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    headers, group, zone_id = await _seed(
        db_session, client, "www IN A 192.0.2.80", "old IN A 192.0.2.81"
    )
    space = IPSpace(name="s-6662")
    db_session.add(space)
    await db_session.flush()
    block = IPBlock(space_id=space.id, network="10.253.0.0/16", name="b")
    db_session.add(block)
    await db_session.flush()
    subnet = Subnet(
        space_id=space.id,
        block_id=block.id,
        network="10.253.70.0/24",
        name="n",
        dns_zone_id=str(zone_id),
    )
    db_session.add(subnet)
    zone = await db_session.get(DNSZone, zone_id)
    assert zone is not None
    zone.dnssec_enabled = True
    zone.allow_transfer = ["192.0.2.99"]
    db_session.add(
        DNSRecord(
            zone_id=zone_id,
            name="printer",
            fqdn="printer.corp.example.",
            record_type="A",
            value="10.253.70.5",
            auto_generated=True,
        )
    )
    db_session.add(
        DNSPool(group_id=group, zone_id=zone_id, name="p", record_name="lb", record_type="A")
    )
    await db_session.commit()
    subnet_id = subnet.id

    new_file = _zone_file(
        "www IN A 192.0.2.90",
        "printer IN A 10.9.9.9",
        "lb IN A 192.0.2.1",
        serial=5,
    )
    plan = await _preview(client, headers, group, new_file)
    shown = plan["conflicts"][0]["overwrite"]
    assert shown["refusal"] is None
    assert shown["removed"] == {"A": 2}
    assert shown["added"] == {"A": 1}
    assert shown["kept"] == {"IPAM": 1}
    assert any("1 subnet(s)" in s for s in shown["stays"])
    assert any("1 DNS pool(s)" in s for s in shown["stays"])
    assert any("DNSSEC" in s for s in shown["stays"])
    assert any("10.253.70.5" in n for n in shown["notes"])
    assert any("DNS pool" in n for n in shown["notes"])

    result = await _commit(client, headers, group, plan, "overwrite")
    assert result["action_taken"] == "overwrote", result
    assert result["zone_id"] == str(zone_id)
    assert (result["records_created"], result["records_deleted"]) == (1, 2)
    assert result["overwrite"]["kept"] == {"IPAM": 1}

    records = await _records(db_session, zone_id)
    assert ("printer", "A", "10.253.70.5") in records
    assert ("www", "A", "192.0.2.90") in records
    assert ("www", "A", "192.0.2.80") not in records
    assert ("printer", "A", "10.9.9.9") not in records
    assert ("lb", "A", "192.0.2.1") not in records
    zone = await db_session.get(DNSZone, zone_id)
    assert zone is not None
    assert zone.dnssec_enabled and zone.allow_transfer == ["192.0.2.99"]
    assert zone.last_serial > 5
    fresh = await db_session.get(Subnet, subnet_id)
    assert fresh is not None and fresh.dns_zone_id == str(zone_id)
    ops = (
        (await db_session.execute(select(DNSRecordOp).where(DNSRecordOp.zone_name == zone.name)))
        .scalars()
        .all()
    )
    sent = {(o.op, o.record["name"]) for o in ops if o.target_serial == zone.last_serial}
    assert sent == {("delete", "www"), ("delete", "old"), ("create", "www")}

    # The same plan again changes nothing.
    serial = zone.last_serial
    again = await _commit(client, headers, group, plan, "overwrite")
    assert (again["records_created"], again["records_deleted"], again["records_updated"]) == (
        0,
        0,
        0,
    )
    db_session.expire_all()
    zone = await db_session.get(DNSZone, zone_id)
    assert zone is not None and zone.last_serial == serial


@pytest.mark.asyncio
async def test_overwrite_without_the_zone_file_removes_nothing(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    headers, group, zone_id = await _seed(db_session, client, "www IN A 192.0.2.80")
    plan = await _preview(client, headers, group, None)
    assert "no records" in plan["conflicts"][0]["overwrite"]["refusal"]
    result = await _commit(client, headers, group, plan, "overwrite")
    assert result["action_taken"] == "failed"
    assert len(await _records(db_session, zone_id)) == 3


@pytest.mark.asyncio
async def test_overwrite_refuses_a_type_change_that_would_strand_records(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    headers, group, zone_id = await _seed(db_session, client, "www IN A 192.0.2.80")
    named = 'zone "corp.example" { type forward; forwarders { 192.0.2.7; }; };\n'
    plan = await _preview(client, headers, group, None, named=named)
    assert "forward zone" in plan["conflicts"][0]["overwrite"]["refusal"]
    result = await _commit(client, headers, group, plan, "overwrite")
    assert result["action_taken"] == "failed"
    assert "forward zone" in result["error"]
    db_session.expire_all()
    zone = await db_session.get(DNSZone, zone_id)
    assert zone is not None and zone.zone_type == "primary"
    assert len(await _records(db_session, zone_id)) == 3


@pytest.mark.asyncio
async def test_overwrite_of_a_signed_zone_holds_ttls_to_one_day(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    headers, group, zone_id = await _seed(db_session, client, "www IN A 192.0.2.80")
    zone = await db_session.get(DNSZone, zone_id)
    assert zone is not None
    zone.dnssec_enabled = True
    await db_session.commit()
    plan = await _preview(client, headers, group, _zone_file("www IN A 192.0.2.80", ttl=604800))
    assert any("86400" in n for n in plan["conflicts"][0]["overwrite"]["notes"])
    result = await _commit(client, headers, group, plan, "overwrite")
    assert result["action_taken"] == "overwrote", result
    records = await _records(db_session, zone_id)
    assert {r.ttl for r in records.values()} == {86400}
    zone = await db_session.get(DNSZone, zone_id)
    assert zone is not None and zone.ttl == 86400


@pytest.mark.asyncio
async def test_overwrite_keeps_srv_members_that_differ_by_port(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    lines = ("_x._tcp IN SRV 0 0 80 host", "_x._tcp IN SRV 0 0 443 host", "host IN A 192.0.2.8")
    headers, group, zone_id = await _seed(db_session, client, *lines)
    plan = await _preview(client, headers, group, _zone_file(*lines))
    result = await _commit(client, headers, group, plan, "overwrite")
    assert (result["records_created"], result["records_updated"], result["records_deleted"]) == (
        0,
        0,
        0,
    )
    db_session.expire_all()
    ports = (
        await db_session.execute(
            select(DNSRecord.port).where(
                DNSRecord.zone_id == zone_id, DNSRecord.record_type == "SRV"
            )
        )
    ).scalars()
    assert sorted(ports) == [80, 443]
    assert (await db_session.get(DNSServerGroup, group)) is not None


@pytest.mark.asyncio
async def test_overwrite_that_fails_half_way_changes_nothing(
    db_session: AsyncSession, client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    headers, group, zone_id = await _seed(db_session, client, "www IN A 192.0.2.80")
    plan = await _preview(client, headers, group, _zone_file("api IN A 192.0.2.81"))

    async def _fail(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("no server")

    monkeypatch.setattr("app.services.dns_import.overwrite.enqueue_record_ops_batch", _fail)
    result = await _commit(client, headers, group, plan, "overwrite")
    assert result["action_taken"] == "failed", result
    records = await _records(db_session, zone_id)
    assert ("www", "A", "192.0.2.80") in records
    assert ("api", "A", "192.0.2.81") not in records
    updates = await db_session.execute(select(AuditLog).where(AuditLog.action == "update"))
    assert updates.scalars().all() == []


@pytest.mark.asyncio
async def test_overwrite_follows_the_zones_own_names_rule_and_record_limit(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    """#3582 — one record past the zone's limit, or a name it does not accept,
    and BIND would not load the zone."""
    headers, group, zone_id = await _seed(db_session, client, "www IN A 192.0.2.80")
    zone = await db_session.get(DNSZone, zone_id)
    assert zone is not None
    zone.max_records_per_type = 2
    zone.check_names = "ignore"
    await db_session.commit()
    many = [f"rr IN A 192.0.2.{n}" for n in range(1, 4)]
    plan = await _preview(client, headers, group, _zone_file("bad_name IN A 192.0.2.9", *many))
    notes = plan["conflicts"][0]["overwrite"]["notes"]
    assert [n for n in notes if "more than 2 records" in n and "192.0.2.3" in n], notes
    assert not [n for n in notes if "bad_name" in n]
    result = await _commit(client, headers, group, plan, "overwrite")
    assert result["action_taken"] == "overwrote", result
    records = await _records(db_session, zone_id)
    assert sorted(v for n, _t, v in records if n == "rr") == ["192.0.2.1", "192.0.2.2"]
    assert ("bad_name", "A", "192.0.2.9") in records


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("held", "file", "after"),
    [
        # What is here and in the file stays, and fills the limit first.
        ((212, 213), (211, 212, 213), [212, 213]),
        ((213,), (211, 212, 213), [211, 213]),
        # What leaves makes room.
        ((213, 214), (211, 212), [211, 212]),
        # Nothing is taken away to get under it.
        ((211, 212, 213), (211, 212, 213, 214), [211, 212, 213]),
    ],
)
async def test_overwrite_counts_what_the_zone_keeps_toward_its_record_limit(
    db_session: AsyncSession,
    client: AsyncClient,
    held: tuple[int, ...],
    file: tuple[int, ...],
    after: list[int],
) -> None:
    """Counted in the file's order alone, .213 was the one left out: it was here
    and stayed, .211 came beside it, and BIND refused the zone."""

    def rr(numbers: tuple[int, ...]) -> list[str]:
        return [f"rr IN A 192.0.2.{n}" for n in numbers]

    headers, group, zone_id = await _seed(db_session, client, *rr(held))
    zone = await db_session.get(DNSZone, zone_id)
    assert zone is not None
    zone.max_records_per_type = 2
    await db_session.commit()
    plan = await _preview(client, headers, group, _zone_file(*rr(file)))
    notes = plan["conflicts"][0]["overwrite"]["notes"]
    result = await _commit(client, headers, group, plan, "overwrite")
    assert result["action_taken"] == "overwrote", result
    records = await _records(db_session, zone_id)
    assert sorted(v for n, _t, v in records if n == "rr") == [f"192.0.2.{n}" for n in after]
    left_out = sorted(set(file) - set(after))
    limited = [n.split(":")[0] for n in notes if "more than 2 records" in n]
    assert limited == [f"rr A 192.0.2.{n}" for n in left_out], notes


@pytest.mark.asyncio
async def test_overwrite_counts_a_record_of_one_view_toward_the_limit(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    """An imported record is served in every view, beside the view's own."""
    headers, group, zone_id = await _seed(db_session, client, "www IN A 192.0.2.80")
    zone = await db_session.get(DNSZone, zone_id)
    assert zone is not None
    zone.max_records_per_type = 2
    view = DNSView(group_id=group, name="inside", match_clients=["any"])
    db_session.add(view)
    await db_session.flush()
    db_session.add(
        DNSRecord(
            zone_id=zone_id,
            view_id=view.id,
            name="rr",
            fqdn="rr.corp.example.",
            record_type="A",
            value="192.0.2.99",
            pool_member_id=None,
            tags={},
            auto_generated=True,
        )
    )
    await db_session.commit()
    rr = [f"rr IN A 192.0.2.{n}" for n in (99, 1, 2)]
    plan = await _preview(client, headers, group, _zone_file("www IN A 192.0.2.80", *rr))
    await _commit(client, headers, group, plan, "overwrite")
    records = await _records(db_session, zone_id)
    assert len([1 for n, _t, _v in records if n == "rr"]) == 2
