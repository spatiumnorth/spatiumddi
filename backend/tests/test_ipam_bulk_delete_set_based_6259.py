"""#6259: a permanent bulk delete and an orphan purge work in statements over
the whole selection, not one set per address, and write their audit rows after
the slow part, so the audit-chain lock (which every other write needs) is held
only briefly."""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import event, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.audit import AuditLog
from app.models.dns import DNSRecord, DNSRecordOp, DNSServer
from app.models.ipam import IPAddress, Subnet
from tests.conftest import _test_engine
from tests.test_dhcp_static_readdress_live_lease import _superadmin_token

pytestmark = pytest.mark.asyncio

_FEW, _MANY = 4, 40


async def _call(client: AsyncClient, h: dict[str, str], path: str, body: dict[str, Any]) -> Any:
    r = await client.post(f"/api/v1{path}", headers=h, json=body)
    assert r.status_code in (200, 201), r.text
    return r.json()


async def _seed(client: AsyncClient, db: AsyncSession) -> tuple[dict[str, str], str, str]:
    """A /24 publishing into a forward and a reverse zone on one BIND server."""
    h = {"Authorization": f"Bearer {await _superadmin_token(db)}"}
    await db.commit()
    group = (await _call(client, h, "/dns/groups", {"name": "g"}))["id"]
    db.add(
        DNSServer(
            group_id=uuid.UUID(group),
            name="ns1",
            driver="bind9",
            host="192.0.2.1",
            is_primary=True,
        )
    )
    await db.commit()
    zone = await _call(
        client,
        h,
        f"/dns/groups/{group}/zones",
        {
            "name": "set.example",
            "zone_type": "primary",
            "primary_ns": "ns1.set.example",
            "admin_email": "admin.set.example",
        },
    )
    space = (await _call(client, h, "/ipam/spaces", {"name": "s"}))["id"]
    block = await _call(
        client,
        h,
        "/ipam/blocks",
        {
            "space_id": space,
            "network": "10.62.0.0/16",
            "name": "b",
            "dns_inherit_settings": False,
            "dns_group_ids": [group],
            "dns_zone_id": zone["id"],
        },
    )
    subnet = await _call(
        client,
        h,
        "/ipam/subnets",
        {"space_id": space, "block_id": block["id"], "network": "10.62.1.0/24", "name": "s"},
    )
    return h, subnet["id"], zone["id"]


async def _addresses(
    client: AsyncClient, db: AsyncSession, h: dict[str, str], subnet: str, first: int, n: int
) -> list[str]:
    await _call(
        client,
        h,
        f"/ipam/subnets/{subnet}/bulk-allocate",
        {
            "range_start": f"10.62.1.{first}",
            "range_end": f"10.62.1.{first + n - 1}",
            "hostname_template": "h{n}",
            "template_start": first,
        },
    )
    wanted = [f"10.62.1.{first + i}" for i in range(n)]
    res = await db.execute(select(IPAddress.id).where(IPAddress.address.in_(wanted)))
    return [str(i) for i in res.scalars().all()]


async def _statements(client: AsyncClient, h: dict[str, str], path: str, body: Any) -> list[str]:
    seen: list[str] = []

    def _note(_conn: Any, _cursor: Any, statement: str, *_rest: Any) -> None:
        seen.append(statement)

    event.listen(_test_engine.sync_engine, "before_cursor_execute", _note)
    try:
        await _call(client, h, path, body)
    finally:
        event.remove(_test_engine.sync_engine, "before_cursor_execute", _note)
    return seen


def _first(seen: list[str], prefix: str) -> int:
    return next(i for i, s in enumerate(seen) if s.startswith(prefix))


@pytest.mark.parametrize("kind", ["bulk", "purge"])
async def test_statement_count_does_not_grow_with_the_selection(
    client: AsyncClient, db_session: AsyncSession, kind: str
) -> None:
    h, subnet, zone_id = await _seed(client, db_session)
    counts = []
    for first, n in ((10, _FEW), (100, _MANY)):
        ids = await _addresses(client, db_session, h, subnet, first, n)
        assert len(ids) == n
        if kind == "purge":
            await _call(client, h, "/ipam/addresses/bulk-delete", {"ip_ids": ids})
            path, body = f"/ipam/subnets/{subnet}/orphans/purge", {"ip_ids": ids}
        else:
            path = "/ipam/addresses/bulk-delete"
            body = {"ip_ids": ids, "permanent": True}
        seen = await _statements(client, h, path, body)
        counts.append(len(seen))

        # The audit rows (and so the audit-chain lock) after the deletes.
        assert _first(seen, "DELETE FROM ip_address") < _first(seen, "INSERT INTO audit_log")

        db_session.expire_all()
        uids = [uuid.UUID(i) for i in ids]
        left = select(func.count()).select_from(IPAddress).where(IPAddress.id.in_(uids))
        assert await db_session.scalar(left) == 0
        audited = await db_session.execute(
            select(AuditLog.old_value).where(
                AuditLog.action == "delete",
                AuditLog.resource_type == "ip_address",
                AuditLog.resource_id.in_(ids),
            )
        )
        old_values = audited.scalars().all()
        assert len(old_values) == n
        assert {v["status"] for v in old_values} == {"allocated" if kind == "bulk" else "orphan"}

    assert counts[1] <= counts[0] + 3, counts

    # Every record is gone, and each was retracted on the wire.
    records = select(func.count()).select_from(DNSRecord).where(DNSRecord.name.like("h%"))
    assert await db_session.scalar(records) == 0
    deletes = (
        select(func.count())
        .select_from(DNSRecordOp)
        .where(DNSRecordOp.op == "delete", DNSRecordOp.record["type"].astext == "A")
    )
    assert await db_session.scalar(deletes) == _FEW + _MANY
    counted = await db_session.scalar(
        select(Subnet.allocated_ips).where(Subnet.id == uuid.UUID(subnet))
    )
    assert counted == 1  # the gateway
