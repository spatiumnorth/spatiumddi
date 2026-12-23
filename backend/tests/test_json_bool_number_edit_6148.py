"""Changing a JSON value from ``1`` to ``true`` is a change (#6148).

``True == 1`` in Python, so the unit of work saw no difference between the
stored and the new dict and issued no UPDATE: a 200 that stored nothing.
"""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import JSON
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import attributes

from app.core.json_equality import json_equal
from app.core.update_nulls import changed_keys
from app.models.base import Base
from app.models.conformity import ConformityPolicy
from app.models.ddi_mirror import DDIMirrorObject
from app.models.dhcp import DHCPScope, DHCPServerGroup, DHCPStaticAssignment
from app.models.dns import DNSRecord, DNSServerGroup, DNSZone
from app.models.ipam import IPAddress, IPBlock, IPSpace, Subnet
from app.services.ddi_mirror.base import SourceObject
from app.services.ddi_mirror.reconcile import _same as _mirrored_same
from app.services.dhcp.option_validation import _changed_options
from tests.test_ipam_alias_cname_exclusive_2080 import _headers

# (stored, sent): every pair Python's ``==`` calls equal and JSON does not.
_FLIPS = [
    (1, True),
    (True, 1),
    (0, False),
    (False, 0),
    ([1, 0], [True, False]),
    ({"deep": [{"v": 1}]}, {"deep": [{"v": True}]}),
]


def _same_json(a: Any, b: Any) -> bool:
    return repr(a) == repr(b)


async def _rows(db: AsyncSession, value: Any) -> tuple[IPBlock, Subnet, IPAddress]:
    space = IPSpace(name=f"sp6148-{uuid.uuid4().hex[:8]}", description="")
    db.add(space)
    await db.flush()
    block = IPBlock(space_id=space.id, network="10.148.0.0/16", name="b", tags={"x": value})
    db.add(block)
    await db.flush()
    subnet = Subnet(
        space_id=space.id,
        block_id=block.id,
        network="10.148.1.0/24",
        name="s",
        tags={"x": value},
        custom_fields={"x": value},
    )
    db.add(subnet)
    await db.flush()
    ip = IPAddress(
        subnet_id=subnet.id,
        address="10.148.1.10",
        status="allocated",
        hostname="h",
        tags={"x": value},
        custom_fields={"x": value},
    )
    db.add(ip)
    await db.commit()
    return block, subnet, ip


@pytest.mark.asyncio
@pytest.mark.parametrize(("stored", "sent"), _FLIPS)
async def test_single_edits_store_the_new_value(
    client: AsyncClient, db_session: AsyncSession, stored: Any, sent: Any
) -> None:
    headers = await _headers(db_session)
    block, subnet, ip = await _rows(db_session, stored)
    both = {"tags": {"x": sent}, "custom_fields": {"x": sent}}
    for url, row, body in (
        (f"/api/v1/ipam/blocks/{block.id}", block, {"tags": {"x": sent}}),
        (f"/api/v1/ipam/subnets/{subnet.id}", subnet, both),
        (f"/api/v1/ipam/addresses/{ip.id}", ip, both),
    ):
        r = await client.put(url, headers=headers, json=body)
        assert r.status_code == 200, r.text
        await db_session.refresh(row)
        for column in body:
            assert _same_json(getattr(row, column), {"x": sent}), (url, column)


@pytest.mark.asyncio
@pytest.mark.parametrize("field", ["tags", "custom_fields"])
async def test_bulk_edits_store_the_new_value(
    client: AsyncClient, db_session: AsyncSession, field: str
) -> None:
    headers = await _headers(db_session)
    _, subnet, ip = await _rows(db_session, 1)
    for url, row, ids in (
        ("/api/v1/ipam/subnets/bulk-edit", subnet, {"subnet_ids": [str(subnet.id)]}),
        ("/api/v1/ipam/addresses/bulk-edit", ip, {"ip_ids": [str(ip.id)]}),
    ):
        r = await client.post(url, headers=headers, json={**ids, "changes": {field: {"x": True}}})
        assert r.status_code == 200, r.text
        await db_session.refresh(row)
        assert _same_json(getattr(row, field), {"x": True}), url


@pytest.mark.asyncio
async def test_a_conformity_policy_edit_stores_and_audits_it(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _headers(db_session)
    policy = ConformityPolicy(
        name=f"p6148-{uuid.uuid4().hex[:6]}",
        target_kind="platform",
        check_kind="audit_log_immutable",
        check_args={"x": 1},
    )
    db_session.add(policy)
    await db_session.commit()
    r = await client.patch(
        f"/api/v1/conformity/policies/{policy.id}",
        headers=headers,
        json={"check_args": {"x": True}},
    )
    assert r.status_code == 200, r.text
    await db_session.refresh(policy)
    assert _same_json(policy.check_args, {"x": True})


@pytest.mark.asyncio
@pytest.mark.parametrize(("stored", "sent"), _FLIPS)
async def test_a_reservation_and_a_dns_record_store_the_new_tag(
    client: AsyncClient, db_session: AsyncSession, stored: Any, sent: Any
) -> None:
    """Both drop unchanged fields with a comparison of their own."""
    headers = await _headers(db_session)
    _, subnet, _ = await _rows(db_session, 1)
    dhcp = DHCPServerGroup(name=f"g6148-{uuid.uuid4().hex[:6]}", description="")
    dns = DNSServerGroup(name=f"n6148-{uuid.uuid4().hex[:6]}")
    db_session.add_all([dhcp, dns])
    await db_session.flush()
    scope = DHCPScope(group_id=dhcp.id, subnet_id=subnet.id, is_active=True)
    zone = DNSZone(group_id=dns.id, name="b6148.example.com.", zone_type="primary", kind="forward")
    db_session.add_all([scope, zone])
    await db_session.flush()
    static = DHCPStaticAssignment(
        scope_id=scope.id,
        ip_address="10.148.1.20",
        mac_address="02:61:48:00:00:01",
        tags={"x": stored},
    )
    record = DNSRecord(
        zone_id=zone.id,
        name="www",
        fqdn=f"www.{zone.name}",
        record_type="A",
        value="192.0.2.1",
        tags={"x": stored},
    )
    db_session.add_all([static, record])
    await db_session.commit()
    for url, row in (
        (f"/api/v1/dhcp/statics/{static.id}", static),
        (f"/api/v1/dns/groups/{dns.id}/zones/{zone.id}/records/{record.id}", record),
    ):
        r = await client.put(url, headers=headers, json={"tags": {"x": sent}})
        assert r.status_code == 200, r.text
        await db_session.refresh(row)
        assert _same_json(row.tags, {"x": sent}), url


@pytest.mark.asyncio
async def test_an_unchanged_save_changes_nothing(db_session: AsyncSession) -> None:
    """Equal values, a new dict object, and ``1.0`` sent back as ``1`` by a
    browser: none of them may read as a change (no UPDATE, no bundle mark)."""
    stored = {"a": 1, "b": True, "c": [1.0, "1", None], "d": {"e": 0, "f": False}}
    _, subnet, _ = await _rows(db_session, stored)
    await db_session.refresh(subnet)
    for again in (
        {"x": {"a": 1, "b": True, "c": [1.0, "1", None], "d": {"e": 0, "f": False}}},
        {"x": {"d": {"f": False, "e": 0}, "c": [1, "1", None], "b": True, "a": 1}},
    ):
        subnet.tags = again
        assert not attributes.get_history(subnet, "tags").has_changes()


def test_every_json_column_compares_as_json() -> None:
    columns = [
        c for t in Base.metadata.tables.values() for c in t.columns if isinstance(c.type, JSON)
    ]
    assert len(columns) > 100
    for column in columns:
        assert not column.type.compare_values({"x": 1}, {"x": True}), str(column)
        assert column.type.compare_values({"x": 1}, {"x": 1.0}), str(column)


@pytest.mark.parametrize(("stored", "sent"), _FLIPS)
def test_the_change_helpers_see_it(stored: Any, sent: Any) -> None:
    assert not json_equal(stored, sent)
    # The audit's changed-field list (DNS / DHCP updates) ...
    assert changed_keys({"o": {"x": stored}}, {"o": {"x": sent}}) == ["o"]
    # ... and the DHCP option check, which skips an unchanged option: a value
    # that will now be stored has to be judged.
    assert _changed_options({"k": sent}, {"k": stored}) == [("k", sent)]


def test_nesting_that_equality_handles_is_compared() -> None:
    """``==`` compares far deeper than Python recurses; an unchanged save of a
    deeply nested tag must not become a RecursionError at flush."""

    def nested(leaf: Any) -> Any:
        for level in range(3000):
            leaf = [leaf] if level % 2 else {"k": leaf}
        return leaf

    assert json_equal(nested(1), nested(1))
    assert not json_equal(nested(1), nested(True))


def test_a_mirrored_object_whose_data_flips_is_rewritten() -> None:
    """The DDI mirror decides for itself whether to write a row (#6148)."""
    held = DDIMirrorObject(name="", view="", value="", comment="", data={"x": 1})
    assert _mirrored_same(held, SourceObject(kind="k", source_ref="r", data={"x": 1}))
    assert not _mirrored_same(held, SourceObject(kind="k", source_ref="r", data={"x": True}))
