"""#6621 -- an address import publishes no DNS for a deleted (orphan) address."""

from __future__ import annotations

import pytest
from fastapi import Response
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.dns import router as dns_router
from app.api.v1.ipam.router import IPAddressUpdate, update_address
from app.core.security import hash_password
from app.models.audit import AuditLog
from app.models.auth import User
from app.models.dns import DNSRecord, DNSServerGroup, DNSZone
from app.models.ipam import IPAddress, IPBlock, IPSpace, Subnet
from app.services.dhcp.static_ipam import IPAMStaticSync
from app.services.ipam_io import (
    commit_address_import,
    export_subtree,
    parse_payload,
    preview_address_import,
)
from tests.test_dns_zone_row_audit_lock_order_3503 import _record_create_holds_zone_row_then

ADDR = "10.0.62.10"
LIVE = "10.0.62.20"


async def _world(db: AsyncSession, tag: str):
    g = DNSServerGroup(name=f"g-{tag}", description="")
    db.add(g)
    await db.flush()
    zone = DNSZone(group_id=g.id, name=f"z-{tag}.test.", kind="forward")
    rev = DNSZone(group_id=g.id, name="62.0.10.in-addr.arpa.", kind="reverse")
    db.add_all([zone, rev])
    space = IPSpace(name=f"sp-{tag}", description="")
    db.add(space)
    await db.flush()
    block = IPBlock(space_id=space.id, network="10.0.0.0/16", name="b")
    db.add(block)
    await db.flush()
    subnet = Subnet(
        space_id=space.id,
        block_id=block.id,
        network="10.0.62.0/24",
        name="n",
        total_ips=254,
        dns_inherit_settings=False,
        dns_group_ids=[str(g.id)],
        dns_zone_id=str(zone.id),
    )
    db.add(subnet)
    user = User(
        username=f"u{tag}",
        email=f"{tag}@example.com",
        display_name="U",
        hashed_password=hash_password("x" * 10),
        is_superadmin=True,
    )
    db.add(user)
    await db.flush()
    return space, subnet, zone, user


async def _import(db: AsyncSession, user: User, subnet: Subnet, csv: str, strategy="overwrite"):
    return await commit_address_import(
        db,
        parse_payload(csv.encode(), "x.csv", None),
        current_user=user,
        subnet_id=subnet.id,
        strategy=strategy,
    )


async def _row(db: AsyncSession, address: str) -> IPAddress:
    return (await db.execute(select(IPAddress).where(IPAddress.address == address))).scalar_one()


async def _types(db: AsyncSession, address: str) -> list[str]:
    ip = await _row(db, address)
    res = await db.execute(select(DNSRecord.record_type).where(DNSRecord.ip_address_id == ip.id))
    return sorted(res.scalars().all())


async def _allocated_with_alias(db: AsyncSession, user: User, subnet: Subnet, zone: DNSZone):
    await _import(db, user, subnet, f"address,hostname\n{ADDR},web\n")
    ip = await _row(db, ADDR)
    db.add(
        DNSRecord(
            zone_id=zone.id,
            name="www",
            fqdn=f"www.{zone.name}",
            record_type="CNAME",
            value=f"web.{zone.name}",
            auto_generated=True,
            ip_alias=True,
            ip_address_id=ip.id,
        )
    )
    await db.flush()
    assert await _types(db, ADDR) == ["A", "CNAME", "PTR"]


def _withheld(result) -> list[str]:
    return [e for e in result.errors if "without DNS records" in e]


@pytest.mark.asyncio
async def test_reimport_of_export_leaves_orphan_out_of_dns(db_session: AsyncSession) -> None:
    space, subnet, zone, user = await _world(db_session, "rt")
    db_session.add_all(
        [
            IPAddress(subnet_id=subnet.id, address=ADDR, status="orphan", hostname="web"),
            # In its zone: a row with no zone and no record is one kept out of
            # DNS, which a re-import leaves out (#6421).
            IPAddress(
                subnet_id=subnet.id,
                address=LIVE,
                status="allocated",
                hostname="web",
                forward_zone_id=zone.id,
            ),
        ]
    )
    await db_session.flush()
    data, _, _ = await export_subtree(
        db_session, space_id=space.id, format="csv", include_addresses=True
    )
    parsed = parse_payload(data, "rt.csv", None)
    preview = await preview_address_import(
        db_session, parsed, subnet_id=subnet.id, strategy="overwrite"
    )
    flagged = [r.network for r in preview.updates if "dns_warning" in r.details]
    assert flagged == [ADDR]

    result = await commit_address_import(
        db_session, parsed, current_user=user, subnet_id=subnet.id, strategy="overwrite"
    )

    assert result.updated == 2, result.errors
    assert await _types(db_session, ADDR) == []
    assert await _types(db_session, LIVE) == ["A", "PTR"]
    assert result.dns_synced == 1
    assert _withheld(result) == result.errors
    assert result.errors[0].startswith("1 address(es)")


@pytest.mark.asyncio
async def test_new_orphan_row_has_no_records_and_restore_publishes(
    db_session: AsyncSession,
) -> None:
    _, subnet, zone, user = await _world(db_session, "new")
    result = await _import(
        db_session,
        user,
        subnet,
        f"address,hostname,status\n{ADDR},web,orphan\n{LIVE},web2,allocated\n",
        strategy="fail",
    )
    assert result.created == 2 and result.dns_synced == 1, result.errors
    assert await _types(db_session, ADDR) == []
    assert await _types(db_session, LIVE) == ["A", "PTR"]
    assert len(_withheld(result)) == 1
    ip = await _row(db_session, ADDR)
    assert ip.forward_zone_id == zone.id

    await update_address(ip.id, IPAddressUpdate(status="allocated"), user, db_session)
    assert await _types(db_session, ADDR) == ["A", "PTR"]


@pytest.mark.asyncio
async def test_change_to_orphan_withdraws_and_back_republishes(db_session: AsyncSession) -> None:
    _, subnet, zone, user = await _world(db_session, "wd")
    await _allocated_with_alias(db_session, user, subnet, zone)

    result = await _import(db_session, user, subnet, f"address,status\n{ADDR},orphan\n")
    assert result.updated == 1
    assert await _types(db_session, ADDR) == []
    assert len(_withheld(result)) == 1

    # A second pass over the orphan changes nothing.
    await _import(db_session, user, subnet, f"address,hostname,status\n{ADDR},web,orphan\n")
    assert await _types(db_session, ADDR) == []

    result = await _import(db_session, user, subnet, f"address,status\n{ADDR},allocated\n")
    assert result.errors == []
    assert result.dns_synced == 1
    assert await _types(db_session, ADDR) == ["A", "CNAME", "PTR"]


@pytest.mark.asyncio
async def test_put_status_orphan_takes_records_out(db_session: AsyncSession) -> None:
    _, subnet, zone, user = await _world(db_session, "put")
    await _allocated_with_alias(db_session, user, subnet, zone)
    ip = await _row(db_session, ADDR)

    await update_address(ip.id, IPAddressUpdate(status="orphan"), user, db_session)
    assert await _types(db_session, ADDR) == []

    await update_address(ip.id, IPAddressUpdate(status="allocated"), user, db_session)
    assert await _types(db_session, ADDR) == ["A", "CNAME", "PTR"]


@pytest.mark.asyncio
async def test_back_from_orphan_with_no_zone_publishes_nothing(db_session: AsyncSession) -> None:
    """As Restore: an orphan that remembers no zone (set to "None") stays out."""
    _, subnet, _, user = await _world(db_session, "nz")
    db_session.add(IPAddress(subnet_id=subnet.id, address=ADDR, status="orphan", hostname="web"))
    await db_session.flush()

    await _import(db_session, user, subnet, f"address,status\n{ADDR},allocated\n")
    assert await _types(db_session, ADDR) == []


@pytest.mark.asyncio
async def test_gateway_gets_its_ptr_back(db_session: AsyncSession) -> None:
    _, subnet, _, user = await _world(db_session, "gw")
    await _import(db_session, user, subnet, f"address,hostname\n{ADDR},gateway\n")
    assert await _types(db_session, ADDR) == ["PTR"]

    await _import(db_session, user, subnet, f"address,status\n{ADDR},orphan\n")
    assert await _types(db_session, ADDR) == []

    await _import(db_session, user, subnet, f"address,status\n{ADDR},allocated\n")
    assert await _types(db_session, ADDR) == ["PTR"]


@pytest.mark.asyncio
async def test_put_rename_of_an_orphan_publishes_nothing(db_session: AsyncSession) -> None:
    _, subnet, zone, user = await _world(db_session, "ren")
    await _import(db_session, user, subnet, f"address,hostname,status\n{ADDR},web,orphan\n")
    ip = await _row(db_session, ADDR)

    await update_address(ip.id, IPAddressUpdate(hostname="web2"), user, db_session)
    assert await _types(db_session, ADDR) == []

    await update_address(ip.id, IPAddressUpdate(status="allocated"), user, db_session)
    assert await _types(db_session, ADDR) == ["A", "PTR"]
    assert (await _row(db_session, ADDR)).fqdn == f"web2.{zone.name.rstrip('.')}"


@pytest.mark.asyncio
@pytest.mark.parametrize("status_to", ["orphan", "allocated"])
async def test_alias_audit_rows_come_after_every_zone_lock(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, status_to: str
) -> None:
    """A record create holds the reverse zone when the import arrives. The
    import waits for it without the audit-chain lock, so neither deadlocks."""
    _, subnet, zone, user = await _world(db_session, f"lk{status_to}")
    await _allocated_with_alias(db_session, user, subnet, zone)
    if status_to == "allocated":
        await _import(db_session, user, subnet, f"address,status\n{ADDR},orphan\n")
    rev = (await db_session.execute(select(DNSZone).where(DNSZone.kind == "reverse"))).scalar_one()
    group_id, rev_id, user_id = rev.group_id, rev.id, user.id
    await db_session.commit()

    async def run() -> Response:
        result = await _import(db_session, user, subnet, f"address,status\n{ADDR},{status_to}\n")
        await db_session.commit()
        assert [e for e in result.errors if "failed" in e] == []
        return Response(status_code=200)

    resp, _, held_chain_lock = await _record_create_holds_zone_row_then(
        monkeypatch,
        group_id,
        rev_id,
        user_id,
        dns_router.RecordCreate(name="99", record_type="PTR", value="other.example.com."),
        db_session,
        run,
    )
    assert resp.status_code == 200
    assert held_chain_lock is False
    expected = [] if status_to == "orphan" else ["A", "CNAME", "PTR"]
    assert await _types(db_session, ADDR) == expected


@pytest.mark.asyncio
@pytest.mark.parametrize("to_orphan", [True, False])
async def test_failed_reservation_push_puts_dns_back_with_the_status(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, to_orphan: bool
) -> None:
    """A refused DHCP push restores the old status (#6177): DNS follows it."""
    _, subnet, zone, user = await _world(db_session, f"push{to_orphan}")
    await _allocated_with_alias(db_session, user, subnet, zone)
    if not to_orphan:
        await _import(db_session, user, subnet, f"address,status\n{ADDR},orphan\n")

    async def refused(*_args: object, **_kwargs: object) -> None:
        raise RuntimeError("server refused")

    monkeypatch.setattr("app.services.dhcp.static_ipam.sync_static_for_ipam_row", refused)
    new_status = "orphan" if to_orphan else "allocated"

    result = await _import(db_session, user, subnet, f"address,status\n{ADDR},{new_status}\n")

    assert [e for e in result.errors if "reservation sync failed" in e]
    assert (await _row(db_session, ADDR)).status == ("allocated" if to_orphan else "orphan")
    assert await _types(db_session, ADDR) == (["A", "CNAME", "PTR"] if to_orphan else [])


@pytest.mark.asyncio
@pytest.mark.parametrize("status_to", ["orphan", "allocated"])
async def test_alias_audit_rows_are_not_written_mid_batch(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, status_to: str
) -> None:
    """Later rows still have zones to write, so the alias audit rows wait for
    the commit (#3503): none is in the log when the row's DHCP sync runs."""
    _, subnet, zone, user = await _world(db_session, f"mid{status_to}")
    await _allocated_with_alias(db_session, user, subnet, zone)
    if status_to == "allocated":
        await _import(db_session, user, subnet, f"address,status\n{ADDR},orphan\n")
    await db_session.commit()
    query = select(AuditLog.action).where(AuditLog.resource_type == "dns_record")
    before = len((await db_session.execute(query)).all())
    seen: list[int] = []

    async def spy(db: AsyncSession, *_args: object, **_kwargs: object) -> IPAMStaticSync:
        seen.append(len((await db.execute(query)).all()) - before)
        return IPAMStaticSync()

    monkeypatch.setattr("app.services.dhcp.static_ipam.sync_static_for_ipam_row", spy)
    await _import(db_session, user, subnet, f"address,status\n{ADDR},{status_to}\n")
    assert seen == [0]
    await db_session.commit()
    assert len((await db_session.execute(query)).all()) == before + 1
