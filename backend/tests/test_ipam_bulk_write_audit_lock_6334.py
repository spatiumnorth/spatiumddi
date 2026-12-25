"""#6334: a bulk allocate and a bulk delete that marks orphans work in
statements over the whole selection and write their audit rows last, so the
audit-chain lock (which every other write and sign-in needs) is held only
briefly. The races run two real sessions (``Race`` of #6208)."""

from __future__ import annotations

import asyncio
import uuid
from datetime import UTC, datetime
from typing import Any

import pytest
from fastapi import HTTPException
from httpx import AsyncClient
from sqlalchemy import func, select, text, update
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession

from app.api.v1.ipam import router
from app.models.audit import AuditLog
from app.models.auth import User
from app.models.dns import DNSRecord, DNSRecordOp
from app.models.ipam import IPAddress, Subnet
from app.services import lock_order
from app.services.ai import operations_risky
from tests.test_dhcp_static_readdress_live_lease import _superadmin_token
from tests.test_ipam_bulk_delete_set_based_6259 import _call, _first, _seed, _statements
from tests.test_ipam_delete_beside_edit_6208 import (  # noqa: F401 — fixtures
    Net,
    Race,
    add_address,
    delete,
    engine,
    make_net,
    make_subnet,
    race,
    succeeded,
)

pytestmark = pytest.mark.asyncio


def _range(first: int, n: int) -> dict[str, Any]:
    return {
        "range_start": f"10.62.1.{first}",
        "range_end": f"10.62.1.{first + n - 1}",
        "hostname_template": "h{n}",
        "template_start": first,
    }


def _last(seen: list[str], prefix: str) -> int:
    return max(i for i, s in enumerate(seen) if s.startswith(prefix))


async def _ids(db: AsyncSession, first: int, n: int) -> list[str]:
    wanted = [f"10.62.1.{first + i}" for i in range(n)]
    res = await db.execute(select(IPAddress.id).where(IPAddress.address.in_(wanted)))
    return [str(i) for i in res.scalars().all()]


@pytest.mark.parametrize("kind", ["allocate", "orphan"])
async def test_statements_do_not_grow_and_audit_comes_last(
    client: AsyncClient, db_session: AsyncSession, kind: str
) -> None:
    h, subnet, _zone = await _seed(client, db_session)
    creates = select(func.count()).select_from(DNSRecordOp).where(DNSRecordOp.op == "create")
    before = await db_session.scalar(creates) or 0  # the gateway's PTR
    counts = []
    for first, n in ((10, 4), (100, 40)):
        path = f"/ipam/subnets/{subnet}/bulk-allocate"
        body: dict[str, Any] = _range(first, n)
        if kind == "orphan":
            await _call(client, h, path, body)
            ids = await _ids(db_session, first, n)
            path, body = "/ipam/addresses/bulk-delete", {"ip_ids": ids}
        seen = await _statements(client, h, path, body)
        counts.append(len(seen))

        written = "INSERT INTO dns_record_op"
        assert _last(seen, written) < _first(seen, "INSERT INTO audit_log")

        db_session.expire_all()
        ids = await _ids(db_session, first, n)
        assert len(ids) == n
        audit = (
            await db_session.execute(
                select(AuditLog.action, AuditLog.old_value, AuditLog.new_value).where(
                    AuditLog.resource_type == "ip_address",
                    AuditLog.resource_id.in_(ids),
                    AuditLog.action == ("create" if kind == "allocate" else "update"),
                )
            )
        ).all()
        assert len(audit) == n
        if kind == "allocate":
            assert {(a.new_value["status"], a.new_value["reason"]) for a in audit} == {
                ("allocated", "bulk_allocate")
            }
        else:
            assert {(a.old_value["status"], a.new_value["status"]) for a in audit} == {
                ("allocated", "orphan")
            }

    assert counts[1] <= counts[0] + 3, counts

    records = select(func.count()).select_from(DNSRecord).where(DNSRecord.name.like("h%"))
    ops = select(func.count()).select_from(DNSRecordOp)
    assert await db_session.scalar(creates) == before + 2 * 44  # an A and a PTR each
    counted = await db_session.scalar(
        select(Subnet.allocated_ips).where(Subnet.id == uuid.UUID(subnet))
    )
    assert counted == 45  # with the gateway; an orphan still counts
    if kind == "allocate":
        assert await db_session.scalar(records) == 44
    else:
        assert await db_session.scalar(records) == 0
        assert await db_session.scalar(ops.where(DNSRecordOp.op == "delete")) == 2 * 44


async def test_records_match_what_one_create_writes(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """The set-based path, and the rows it hands to the per-row sync: a name an
    operator already wrote and a reclaimed free row. A name holding a CNAME is
    not allocated."""
    h, subnet, zone_id = await _seed(client, db_session)
    group = await _call_group(client, h)
    records = f"/dns/groups/{group}/zones/{zone_id}/records"
    await _call(client, h, records, {"name": "h21", "record_type": "A", "value": "10.62.1.21"})
    await _call(
        client, h, records, {"name": "h22", "record_type": "CNAME", "value": "x.set.example."}
    )
    db_session.add(
        IPAddress(
            subnet_id=uuid.UUID(subnet),
            address="10.62.1.23",
            status="available",
            hostname="old",
        )
    )
    await db_session.commit()
    await _call(
        client,
        h,
        f"/ipam/subnets/{subnet}/addresses",
        {"address": "10.62.1.10", "hostname": "one"},
    )
    out = await _call(client, h, f"/ipam/subnets/{subnet}/bulk-allocate", _range(20, 5))
    # h22 holds a CNAME, so the name is skipped as a collision (#6090).
    assert (out["created"], out["skipped_fqdn_collision"]) == (4, 1), out

    db_session.expire_all()
    assert (
        await db_session.scalar(
            select(func.count()).select_from(IPAddress).where(IPAddress.address == "10.62.1.22")
        )
        == 0
    )

    async def _shape(address: str) -> tuple[Any, ...]:
        ip = (
            await db_session.execute(select(IPAddress).where(IPAddress.address == address))
        ).scalar_one()
        recs = (
            (
                await db_session.execute(
                    select(DNSRecord)
                    .where(DNSRecord.ip_address_id == ip.id)
                    .order_by(DNSRecord.record_type)
                )
            )
            .scalars()
            .all()
        )
        name = str(ip.hostname)
        host = address.rsplit(".", 1)[1]

        def _n(text: str) -> str:
            return text.replace(name, "NAME").replace(address, "ADDR")

        return (
            _n(str(ip.fqdn)),
            ip.forward_zone_id,
            ip.reverse_zone_id,
            ip.dns_record_id is not None,
            [
                (
                    r.record_type,
                    _n(r.name) if r.record_type != "PTR" else r.name == host,
                    _n(r.fqdn) if r.record_type != "PTR" else r.fqdn.startswith(host + "."),
                    _n(r.value),
                    r.zone_id,
                    r.ttl,
                    r.auto_generated,
                    r.created_by_user_id,
                )
                for r in recs
            ],
        )

    one = await _shape("10.62.1.10")
    assert [r[0] for r in one[4]] == ["A", "PTR"]
    for plain in ("10.62.1.20", "10.62.1.23", "10.62.1.24"):
        assert await _shape(plain) == one, plain
    # h21 adopts the operator's A: a PTR of its own, no second A.
    adopted = await _shape("10.62.1.21")
    assert [r[0] for r in adopted[4]] == ["PTR"] and adopted[3] is True


async def _call_group(client: AsyncClient, h: dict[str, str]) -> str:
    r = await client.get("/api/v1/dns/groups", headers=h)
    return str(r.json()[0]["id"])


def _allocate(net: Net, first: int, n: int, *, dns: bool = True) -> Any:
    async def _write(db: AsyncSession, user: User) -> Any:
        return await router.bulk_allocate_commit(
            net.subnet_id,
            router.BulkAllocateRequest(
                range_start=net.address(first),
                range_end=net.address(first + n - 1),
                hostname_template="b{n}",
                template_start=first,
                create_dns_records=dns,
            ),
            user,
            db,
        )

    return _write


@pytest.mark.parametrize("kind", ["allocate", "orphan"])
async def test_a_write_elsewhere_does_not_wait_for_the_bulk_work(
    client: AsyncClient,
    db_session: AsyncSession,
    engine: AsyncEngine,  # noqa: F811
    race: Race,  # noqa: F811
    kind: str,
) -> None:
    net = await make_net(client, db_session, 150 if kind == "allocate" else 151)
    other = await make_net(client, db_session, 152 if kind == "allocate" else 153)
    if kind == "allocate":
        work = _allocate(net, 20, 3)
    else:
        ids = [await add_address(engine, net, host) for host in (20, 21, 22)]

        async def work(db: AsyncSession, user: User) -> Any:
            return await router.bulk_delete_addresses(
                router.IPAddressBulkDeleteRequest(ip_ids=ids), user, db
            )

    race.hold(router, "_enqueue_dns_op", nth=3)

    async def _create(db: AsyncSession, user: User) -> Any:
        return await add_address(engine, other, 20)

    done, created = await race.run(net.user_id, work, _create)
    succeeded(done, created)
    assert race.parked is False, "the other write waited for the bulk request"


async def test_delete_in_the_subnet_during_a_bulk_allocate(
    client: AsyncClient,
    db_session: AsyncSession,
    engine: AsyncEngine,  # noqa: F811
    race: Race,  # noqa: F811
) -> None:
    """The delete takes the audit-chain lock and then recounts the subnet the
    allocate holds: with a stronger subnet lock the two deadlock."""
    net = await make_net(client, db_session, 154)
    row = IPAddress(subnet_id=net.subnet_id, address=net.address(5), status="allocated")
    db_session.add(row)
    # Counted, so the delete's recount has a figure to write.
    await db_session.execute(
        update(Subnet).where(Subnet.id == net.subnet_id).values(allocated_ips=2)
    )
    await db_session.commit()
    race.hold(router, "_enqueue_dns_op", nth=3)
    allocated, deleted = await race.run(net.user_id, _allocate(net, 20, 3), delete(row.id))
    succeeded(allocated, deleted)
    assert allocated.created == 3
    db_session.expire_all()
    counted = await db_session.scalar(
        select(Subnet.allocated_ips).where(Subnet.id == net.subnet_id)
    )
    assert counted == 4  # three and the gateway


async def test_a_second_bulk_allocate_waits_for_the_first(
    client: AsyncClient,
    db_session: AsyncSession,
    engine: AsyncEngine,  # noqa: F811
    race: Race,  # noqa: F811
) -> None:
    net = await make_net(client, db_session, 155)
    race.hold(router, "_enqueue_dns_op", nth=3)
    one, two = await race.run(net.user_id, _allocate(net, 20, 3), _allocate(net, 20, 4))
    succeeded(one, two)
    assert race.parked is True
    assert (one.created, two.created, two.skipped_in_use) == (3, 1, 3)


async def test_subnet_trashed_during_a_bulk_allocate(
    client: AsyncClient,
    db_session: AsyncSession,
    engine: AsyncEngine,  # noqa: F811
    race: Race,  # noqa: F811
) -> None:
    net = await make_net(client, db_session, 156)
    race.hold(router, "_enqueue_dns_op", nth=3)

    async def _trash(db: AsyncSession, user: User) -> Any:
        await db.execute(
            update(Subnet).where(Subnet.id == net.subnet_id).values(deleted_at=datetime.now(UTC))
        )
        await db.commit()

    allocated, trashed = await race.run(net.user_id, _allocate(net, 20, 3), _trash)
    succeeded(trashed)
    assert isinstance(allocated, HTTPException) and allocated.status_code == 409, repr(allocated)
    assert (
        await db_session.scalar(
            select(func.count()).select_from(IPAddress).where(IPAddress.hostname.like("b%"))
        )
        == 0
    )


async def _live_rows_and_records(db: AsyncSession, net: Net) -> tuple[int, int, int]:
    """The allocated rows, the live records that point at them, and the live
    generated records that no address owns."""
    db.expire_all()
    rows = select(IPAddress.id).where(IPAddress.hostname.like("b%"))
    live = select(func.count()).select_from(DNSRecord).where(DNSRecord.deleted_at.is_(None))
    return (
        await db.scalar(select(func.count()).select_from(rows.subquery())) or 0,
        await db.scalar(live.where(DNSRecord.name.like("b%"))) or 0,
        await db.scalar(live.where(DNSRecord.auto_generated, DNSRecord.ip_address_id.is_(None)))
        or 0,
    )


def _rewrite(net: Net, how: str, sibling: uuid.UUID) -> Any:
    async def _write(db: AsyncSession, user: User) -> Any:
        cidr = f"10.{net.second}.1.0/24"
        if how == "split":
            body = router.SplitSubnetCommitRequest(new_prefix_length=25, confirm_cidr=cidr)
            return await router.split_subnet_commit(net.subnet_id, body, user, db)
        if how == "merge":
            merge = router.MergeSubnetCommitRequest(
                sibling_subnet_ids=[sibling], confirm_cidr=f"10.{net.second}.0.0/23"
            )
            return await router.merge_subnet_commit(net.subnet_id, merge, user, db)
        if how == "edit":
            return await router.update_subnet(
                net.subnet_id, router.SubnetUpdate(gateway=net.address(254)), user, db
            )
        if how == "space":
            space = operations_risky.DeleteSpaceArgs(space_id=uuid.UUID(net.space_id))
            return await operations_risky._apply_delete_space(db, user, space)
        if how == "block":
            args = operations_risky.DeleteBlockArgs(block_id=uuid.UUID(net.block_id))
            return await operations_risky._apply_delete_block(db, user, args)
        gone = operations_risky.DeleteSubnetArgs(
            subnet_id=net.subnet_id, force=True, permanent=how == "permanent"
        )
        return await operations_risky._apply_delete_subnet(db, user, gone)

    return _write


@pytest.mark.parametrize(
    "second,how,held",
    [
        (160, "split", "_enqueue_dns_op"),
        (161, "merge", "_enqueue_dns_op"),
        (162, "edit", "_enqueue_dns_op"),
        (163, "permanent", "validate_custom_field_values"),
        (164, "block", "validate_custom_field_values"),
        (168, "space", "validate_custom_field_values"),
    ],
)
async def test_a_subnet_rewrite_waits_for_a_bulk_allocate(
    client: AsyncClient,
    db_session: AsyncSession,
    engine: AsyncEngine,  # noqa: F811
    race: Race,  # noqa: F811
    second: int,
    how: str,
    held: str,
) -> None:
    """Without the allocation gate these deadlock on the audit-chain lock and
    the subnet row, or split / merge drop the rows not yet committed."""
    net = await make_net(client, db_session, second)
    sibling = uuid.uuid4()
    if how == "merge":
        h = {"Authorization": f"Bearer {await _superadmin_token(db_session)}"}
        await db_session.commit()
        sibling = uuid.UUID(await make_subnet(client, h, net, f"10.{second}.0.0/24"))
    race.hold(router, held, nth=3 if held == "_enqueue_dns_op" else 1)
    allocated, rewritten = await race.run(
        net.user_id, _allocate(net, 20, 3), _rewrite(net, how, sibling)
    )
    succeeded(allocated, rewritten)
    assert allocated.created == 3
    rows, records, ownerless = await _live_rows_and_records(db_session, net)
    if how in ("split", "merge", "edit"):
        assert (rows, records) == (3, 3)
    else:
        assert records == 0
    if how != "merge":  # a merge's own gateway placeholder leaves one (not this)
        assert ownerless == 0


@pytest.mark.parametrize("second,how", [(165, "trash"), (166, "permanent"), (167, "block")])
async def test_a_bulk_allocate_waits_for_a_subnet_delete(
    client: AsyncClient,
    db_session: AsyncSession,
    engine: AsyncEngine,  # noqa: F811
    race: Race,  # noqa: F811
    second: int,
    how: str,
) -> None:
    """The delete is held near its end: the allocate must not put live rows and
    records under the subnet that is about to be gone."""
    net = await make_net(client, db_session, second)
    if how == "trash":
        race.hold(router, "_update_block_utilization")
    else:
        race.hold(AsyncSession, "commit")
    deleted, allocated = await race.run(
        net.user_id, _rewrite(net, how, uuid.uuid4()), _allocate(net, 20, 3)
    )
    succeeded(deleted)
    assert isinstance(allocated, HTTPException) and allocated.status_code in (404, 409), repr(
        allocated
    )
    assert await _live_rows_and_records(db_session, net) == (0, 0, 0)


@pytest.mark.parametrize(
    "second,how,held",
    [(169, "resize", "_update_utilization"), (170, "move", "_update_block_utilization")],
)
async def test_a_subnet_row_writer_does_not_deadlock_with_a_bulk_allocate(
    client: AsyncClient,
    db_session: AsyncSession,
    engine: AsyncEngine,  # noqa: F811
    race: Race,  # noqa: F811
    second: int,
    how: str,
    held: str,
) -> None:
    """A subnet resize and a block move write the subnet row and take the
    audit-chain lock after it. The allocate takes them the other way round at
    its end, so both take the allocation gate first. With names published a
    resize also waits on the reverse zone, so it allocates without."""
    net = await make_net(client, db_session, second)
    h = {"Authorization": f"Bearer {await _superadmin_token(db_session)}"}
    await db_session.commit()
    target = await _call(client, h, "/ipam/spaces", {"name": f"to-{second}"})

    async def _write(db: AsyncSession, user: User) -> Any:
        if how == "resize":
            body = router.SubnetResizeCommitRequest(new_cidr=f"10.{second}.0.0/23")
            return await router.resize_subnet_commit(net.subnet_id, body, user, db)
        move = router.BlockMoveCommitRequest(
            target_space_id=uuid.UUID(target["id"]), confirmation_cidr=f"10.{second}.0.0/16"
        )
        return await router.move_block_commit(uuid.UUID(net.block_id), move, user, db)

    race.hold(router, held)
    dns = how != "resize"
    rewritten, allocated = await race.run(net.user_id, _write, _allocate(net, 20, 3, dns=dns))
    succeeded(rewritten, allocated)
    assert allocated.created == 3
    rows, records, ownerless = await _live_rows_and_records(db_session, net)
    assert (rows, records, ownerless) == (3, 3 if dns else 0, 0)


async def test_a_new_subnet_domain_takes_the_audit_lock_before_the_subnet_row(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """The order a bulk allocate takes them in at its end."""
    h, subnet, zone_id = await _seed(client, db_session)
    seen = await _statements(client, h, f"/ipam/subnets/{subnet}/domains", {"dns_zone_id": zone_id})
    assert _first(seen, "INSERT INTO audit_log") < _first(seen, "UPDATE subnet SET dns_zone_id")


async def test_a_block_move_holds_no_space_lock_while_it_waits_for_a_gate(
    client: AsyncClient,
    db_session: AsyncSession,
    engine: AsyncEngine,  # noqa: F811
) -> None:
    """The gates come first: a resize holds its subnet's gate when it takes the
    space's lock, so a move holding that lock and waiting for the gate would
    deadlock with it. A create in the target space keeps running meanwhile."""
    net = await make_net(client, db_session, 171)
    h = {"Authorization": f"Bearer {await _superadmin_token(db_session)}"}
    await db_session.commit()
    target = await _call(client, h, "/ipam/spaces", {"name": "to-171"})

    async def _move() -> Any:
        async with AsyncSession(engine, expire_on_commit=False) as db:
            user = await db.get(User, net.user_id)
            body = router.BlockMoveCommitRequest(
                target_space_id=uuid.UUID(target["id"]), confirmation_cidr="10.171.0.0/16"
            )
            return await router.move_block_commit(uuid.UUID(net.block_id), body, user, db)

    async with AsyncSession(engine) as holder:
        await lock_order.lock_subnet_allocation(holder, net.subnet_id)
        pid = await holder.scalar(text("SELECT pg_backend_pid()"))
        move = asyncio.create_task(_move())
        async with asyncio.timeout(20):
            while True:
                # pg_stat_activity is frozen at a transaction's first read.
                await holder.execute(text("SELECT pg_stat_clear_snapshot()"))
                if await holder.scalar(
                    text(
                        "SELECT count(*) FROM pg_stat_activity "
                        "WHERE :pid = ANY(pg_blocking_pids(pid))"
                    ),
                    {"pid": pid},
                ):
                    break
                await asyncio.sleep(0.05)
        async with AsyncSession(engine) as create:
            free = await create.scalar(
                text("SELECT pg_try_advisory_xact_lock(:ns, :key)"),
                {"ns": lock_order.IPAM_SPACE_NS, "key": lock_order._space_key(target["id"])},
            )
        await holder.commit()

    moved = await move
    assert free, "the move held the target space's lock while it waited for the gate"
    assert moved.target_space_id == target["id"]
