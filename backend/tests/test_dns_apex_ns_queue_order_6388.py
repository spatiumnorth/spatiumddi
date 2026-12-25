"""A name server saved with its address reaches BIND9 in an order it takes (#6388).

named refuses an update that leaves an apex NS with no address in the zone, and
the agent sends an apex NS in a message of its own, in queue order.
"""

from __future__ import annotations

from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dns import DNSRecordOp
from tests.test_dns_apex_ns_without_address_6242 import _post, _setup

_NS = {"name": "@", "record_type": "NS", "value": "ns7.e.test."}
_A = {"name": "ns7", "record_type": "A", "value": "192.0.2.7"}


async def _queued(db: AsyncSession, after: int = 0) -> list[tuple[str, str, str]]:
    """(op, name, type) in the order an agent is sent them."""
    rows = (
        (await db.execute(select(DNSRecordOp).order_by(DNSRecordOp.created_at, DNSRecordOp.seq)))
        .scalars()
        .all()
    )
    return [(r.op, r.record["name"], r.record["type"]) for r in rows][after:]


@pytest.mark.parametrize("records", [[_NS, _A], [_A, _NS]], ids=["ns-first", "address-first"])
async def test_a_bulk_create_queues_the_address_before_the_ns(
    client: AsyncClient, db_session: AsyncSession, records: list[dict[str, str]]
) -> None:
    h, _, base = await _setup(client, db_session)
    res = await client.post(f"{base}/records/bulk-create", headers=h, json={"records": records})
    assert res.status_code == 201, res.text
    assert await _queued(db_session) == [("create", "ns7", "A"), ("create", "@", "NS")]


async def test_a_zone_file_queues_the_address_before_the_ns(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h, _, base = await _setup(client, db_session)
    zone_file = (
        "$ORIGIN e.test.\n$TTL 3600\n"
        "@ IN SOA ns1.e.test. hostmaster.e.test. 1 3600 600 86400 300\n"
        "@ IN NS ns7.e.test.\n"
        "ns7 IN A 192.0.2.7\n"
    )
    res = await client.post(f"{base}/import/commit", headers=h, json={"zone_file": zone_file})
    assert res.status_code == 200, res.text
    queued = await _queued(db_session)
    assert queued.index(("create", "ns7", "A")) < queued.index(("create", "@", "NS"))


@pytest.mark.parametrize("ns_first", [True, False], ids=["ns-first", "address-first"])
async def test_a_bulk_delete_queues_the_ns_before_its_address(
    client: AsyncClient, db_session: AsyncSession, ns_first: bool
) -> None:
    h, _, base = await _setup(client, db_session)
    a = await _post(client, base, h, "ns7", "A", "192.0.2.7")
    ns = await _post(client, base, h, "@", "NS", "ns7.e.test.")
    before = len(await _queued(db_session))
    ids = [ns["id"], a["id"]] if ns_first else [a["id"], ns["id"]]
    res = await client.post(f"{base}/records/bulk-delete", headers=h, json={"record_ids": ids})
    assert res.json()["deleted"] == 2, res.text
    assert await _queued(db_session, before) == [("delete", "@", "NS"), ("delete", "ns7", "A")]


async def test_a_cname_taking_the_removed_address_stays_behind_it(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """named silently ignores a CNAME added beside an address."""
    h, _, base = await _setup(client, db_session)
    await _post(client, base, h, "ns7", "A", "192.0.2.7")
    await _post(client, base, h, "@", "NS", "ns7.e.test.")
    before = len(await _queued(db_session))
    zone_file = (
        "$ORIGIN e.test.\n$TTL 3600\n"
        "@ IN SOA ns1.e.test. hostmaster.e.test. 1 3600 600 86400 300\n"
        "@ IN NS ns.example.org.\n"
        "ns7 IN CNAME www.example.org.\n"
    )
    res = await client.post(
        f"{base}/import/commit",
        headers=h,
        json={"zone_file": zone_file, "conflict_strategy": "replace"},
    )
    assert res.status_code == 200, res.text
    queued = await _queued(db_session, before)
    order = [queued.index(k) for k in [("delete", "ns7", "A"), ("create", "ns7", "CNAME")]]
    assert order == sorted(order), queued
    assert order[0] > max(i for i, q in enumerate(queued) if q[2] == "NS"), queued


@pytest.mark.parametrize("driver", ["bind9", "powerdns"])
async def test_only_bind9_is_queued_out_of_request_order(
    client: AsyncClient, db_session: AsyncSession, driver: str
) -> None:
    h, _, base = await _setup(client, db_session, driver=driver)
    res = await client.post(f"{base}/records/bulk-create", headers=h, json={"records": [_NS, _A]})
    assert res.status_code == 201, res.text
    types = [q[2] for q in await _queued(db_session)]
    assert types == (["A", "NS"] if driver == "bind9" else ["NS", "A"])


async def test_each_result_stays_with_its_own_record(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    from app.models.dns import DNSZone
    from app.services.dns.record_ops import enqueue_record_ops_batch

    _, zone, _ = await _setup(client, db_session)
    ops: list[dict[str, Any]] = [
        {
            "op": "create",
            "record": {"name": r["name"], "type": r["record_type"], "value": r["value"]},
        }
        for r in (_NS, _A, {"name": "www", "record_type": "A", "value": "192.0.2.8"})
    ]
    rows = await enqueue_record_ops_batch(
        db_session, await db_session.get_one(DNSZone, zone.id), ops
    )
    assert [r.record["name"] for r in rows if r] == ["@", "ns7", "www"]
