"""Audit rows hold enough to undo an edit or a permanent delete (#883).

An IPAM update names every column that moved with its old and new value, and a
permanent delete of an address, a DHCP reservation, a DHCP pool or a DNS record
holds the whole row. The delete tests rebuild the row from the audit entry and
compare it column by column with the one that was deleted.
"""

from __future__ import annotations

import uuid
from datetime import date, datetime
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import inspect as sa_inspect
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.ipam import router as ipam_router
from app.core.update_nulls import (
    AUDIT_INCOMPLETE_KEY,
    AUDIT_VALUE_MAX_CHARS,
    audit_deleted_row,
    audit_diff,
    audit_value,
    stored_values,
)
from app.models.audit import AuditLog
from app.models.dhcp import DHCPPool, DHCPStaticAssignment
from app.models.dns import DNSRecord, DNSTSIGKey
from app.models.ipam import IPAddress, IPBlock, IPSpace, NATMapping, Subnet
from tests.conftest import _TestSessionLocal
from tests.test_address_edit_trashed_reservation_5651 import _setup_trashed
from tests.test_audit_update_old_values_883 import _scope
from tests.test_dns_untouched_save_2463 import _setup

# ── helpers ──────────────────────────────────────────────────────────────


async def _row(db: AsyncSession, model: type, rid: Any) -> Any:
    return (
        await db.execute(
            select(model).where(model.id == rid).execution_options(populate_existing=True)
        )
    ).scalar_one()


async def _audits(db: AsyncSession, action: str, rtype: str, rid: Any = None) -> list[AuditLog]:
    q = select(AuditLog).where(AuditLog.action == action, AuditLog.resource_type == rtype)
    if rid is not None:
        q = q.where(AuditLog.resource_id == str(rid))
    return list((await db.execute(q.order_by(AuditLog.timestamp))).scalars().all())


def _columns(obj: Any) -> dict[str, Any]:
    return {a.key: getattr(obj, a.key) for a in sa_inspect(type(obj)).column_attrs}


def _decode(model: type, old: dict[str, Any]) -> dict[str, Any]:
    """The audit row's JSON as column values: what a re-create starts from."""
    out: dict[str, Any] = {}
    for attr in sa_inspect(model).column_attrs:
        value = old[attr.key]
        try:
            kind = attr.columns[0].type.python_type
        except NotImplementedError:
            kind = None
        if value is not None and kind is uuid.UUID:
            value = uuid.UUID(value)
        elif value is not None and kind in (datetime, date):
            value = kind.fromisoformat(value)
        out[attr.key] = value
    return out


async def _assert_rebuilds(
    db: AsyncSession, model: type, deleted: dict[str, Any], audit: AuditLog
) -> None:
    old = audit.old_value
    assert old is not None and old[AUDIT_INCOMPLETE_KEY] == [], old
    assert set(deleted) <= set(old), set(deleted) - set(old)
    db.add(model(**_decode(model, old)))
    await db.commit()
    rebuilt = _columns(await _row(db, model, deleted["id"]))
    assert {k: audit_value(v) for k, v in rebuilt.items()} == {
        k: audit_value(v) for k, v in deleted.items()
    }


async def _assert_update_recorded(
    db: AsyncSession, model: type, rtype: str, rid: Any, before: dict[str, Any], expect: set[str]
) -> AuditLog:
    """The latest update row names exactly the columns that moved, both sides."""
    row = (await _audits(db, "update", rtype, rid))[-1]
    after = stored_values(await _row(db, model, rid))
    moved = {k for k in before if audit_value(before[k]) != audit_value(after[k])}
    assert expect <= moved, expect - moved
    assert set(row.changed_fields or []) == moved
    assert row.old_value is not None and row.new_value is not None
    assert {k: row.old_value[k] for k in moved} == {k: audit_value(before[k]) for k in moved}
    assert {k: row.new_value[k] for k in moved} == {k: audit_value(after[k]) for k in moved}
    assert set(row.old_value) == moved | {AUDIT_INCOMPLETE_KEY}
    assert row.old_value[AUDIT_INCOMPLETE_KEY] == []
    return row


async def _ipam(client: AsyncClient, db: AsyncSession) -> dict[str, Any]:
    headers, zone = await _setup(db)
    space = (
        await client.post(
            "/api/v1/ipam/spaces", headers=headers, json={"name": f"sp-{uuid.uuid4().hex[:6]}"}
        )
    ).json()
    r = await client.post(
        "/api/v1/ipam/blocks",
        headers=headers,
        json={"space_id": space["id"], "network": "10.64.0.0/16", "name": "b"},
    )
    assert r.status_code == 201, r.text
    block = r.json()
    r = await client.post(
        "/api/v1/ipam/subnets",
        headers=headers,
        json={
            "space_id": space["id"],
            "block_id": block["id"],
            "network": "10.64.1.0/24",
            "name": "s",
        },
    )
    assert r.status_code == 201, r.text
    return {"h": headers, "zone": zone, "space": space, "block": block, "subnet": r.json()}


async def _address(client: AsyncClient, w: dict[str, Any], address: str, **extra: Any) -> str:
    r = await client.post(
        f"/api/v1/ipam/subnets/{w['subnet']['id']}/addresses",
        headers=w["h"],
        json={"address": address, "hostname": "host1", **extra},
    )
    assert r.status_code == 201, r.text
    return str(r.json()["id"])


# ── the helpers ──────────────────────────────────────────────────────────


def test_a_value_not_stored_whole_is_named() -> None:
    long = "v" * (AUDIT_VALUE_MAX_CHARS + 1)
    out = audit_diff(
        {"cut": long, "nest": {"api_token": "a"}, "url": "http://u:pw@h/x", "ok": 1},
        {"cut": "short", "nest": {"api_token": "b"}, "url": "http://h/x", "ok": 2},
    )
    assert out["old_value"][AUDIT_INCOMPLETE_KEY] == ["cut", "nest", "url"]
    assert out["new_value"][AUDIT_INCOMPLETE_KEY] == ["nest"]
    assert out["old_value"]["ok"] == 1


def test_a_whole_value_is_not_named() -> None:
    out = audit_diff({"a": uuid.uuid4(), "b": None}, {"a": uuid.uuid4(), "b": [1, 2]})
    assert out["old_value"][AUDIT_INCOMPLETE_KEY] == []
    assert AUDIT_INCOMPLETE_KEY not in out["new_value"]


@pytest.mark.asyncio
async def test_a_secret_field_of_a_deleted_row_is_never_stored(db_session: AsyncSession) -> None:
    key = DNSTSIGKey(name="k", algorithm="hmac-sha256", secret_encrypted=b"gAAAAA-not-to-be-stored")
    old = await audit_deleted_row(db_session, key)
    assert "secret_encrypted" not in old
    assert old["secret_encrypted_set"] is True
    assert "secret_encrypted" in old[AUDIT_INCOMPLETE_KEY]
    assert "not-to-be-stored" not in repr(old)


# ── updates ──────────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_space_update_records_every_moved_column(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    w = await _ipam(client, db_session)
    sid = w["space"]["id"]
    before = stored_values(await _row(db_session, IPSpace, sid))
    r = await client.put(
        f"/api/v1/ipam/spaces/{sid}",
        headers=w["h"],
        json={
            "name": "renamed",
            "color": "red",
            "ddns_enabled": True,
            "ddns_ttl": 600,
            "vrf_name": "blue",
            "route_targets": ["1:1"],
            "tags": {"env": "prod"},
        },
    )
    assert r.status_code == 200, r.text
    await _assert_update_recorded(
        db_session,
        IPSpace,
        "ip_space",
        sid,
        before,
        {"name", "color", "ddns_enabled", "ddns_ttl", "vrf_name", "route_targets", "tags"},
    )


@pytest.mark.asyncio
async def test_block_update_records_every_moved_column(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    w = await _ipam(client, db_session)
    bid = w["block"]["id"]
    before = stored_values(await _row(db_session, IPBlock, bid))
    r = await client.put(
        f"/api/v1/ipam/blocks/{bid}",
        headers=w["h"],
        json={
            "name": "b2",
            "description": "d",
            "tags": {"env": "prod"},
            "dns_inherit_settings": False,
            "dns_zone_id": str(w["zone"].id),
            "ddns_enabled": True,
            "ddns_ttl": 900,
        },
    )
    assert r.status_code == 200, r.text
    await _assert_update_recorded(
        db_session,
        IPBlock,
        "ip_block",
        bid,
        before,
        {"name", "description", "tags", "dns_inherit_settings", "dns_zone_id", "ddns_ttl"},
    )


@pytest.mark.asyncio
async def test_subnet_update_records_every_moved_column(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    w = await _ipam(client, db_session)
    sid = w["subnet"]["id"]
    before = stored_values(await _row(db_session, Subnet, sid))
    r = await client.put(
        f"/api/v1/ipam/subnets/{sid}",
        headers=w["h"],
        json={
            "description": "d",
            "tags": {"env": "prod"},
            "pci_scope": True,
            "decom_date": "2027-01-31",
            # Sets the zone and, as a side effect, turns inheritance off.
            "dns_zone_id": str(w["zone"].id),
            "gateway": "10.64.1.254",
        },
    )
    assert r.status_code == 200, r.text
    await _assert_update_recorded(
        db_session,
        Subnet,
        "subnet",
        sid,
        before,
        {
            "description",
            "tags",
            "pci_scope",
            "decom_date",
            "dns_zone_id",
            "dns_inherit_settings",
            "gateway",
        },
    )


@pytest.mark.asyncio
async def test_address_update_records_every_moved_column(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    w = await _ipam(client, db_session)
    aid = await _address(client, w, "10.64.1.10", status="reserved")
    before = stored_values(await _row(db_session, IPAddress, aid))
    r = await client.put(
        f"/api/v1/ipam/addresses/{aid}",
        headers=w["h"],
        json={
            "description": "new words",
            "tags": {"env": "prod"},
            "role": "host",
            "status": "allocated",
            "reserved_until": "2027-01-01T00:00:00Z",
        },
    )
    assert r.status_code == 200, r.text
    row = await _assert_update_recorded(
        db_session, IPAddress, "ip_address", aid, before, {"description", "tags", "role", "status"}
    )
    assert row.old_value["description"] == ""


@pytest.mark.asyncio
async def test_untouched_saves_name_no_field(client: AsyncClient, db_session: AsyncSession) -> None:
    w = await _ipam(client, db_session)
    aid = await _address(client, w, "10.64.1.10")
    for url, rtype, rid, body in (
        (f"spaces/{w['space']['id']}", "ip_space", w["space"]["id"], {"name": w["space"]["name"]}),
        (f"blocks/{w['block']['id']}", "ip_block", w["block"]["id"], {"name": "b"}),
        (f"subnets/{w['subnet']['id']}", "subnet", w["subnet"]["id"], {"name": "s"}),
        (f"addresses/{aid}", "ip_address", aid, {"hostname": "host1"}),
    ):
        r = await client.put(f"/api/v1/ipam/{url}", headers=w["h"], json=body)
        assert r.status_code == 200, r.text
        row = (await _audits(db_session, "update", rtype, rid))[-1]
        assert (row.changed_fields, row.old_value, row.new_value) == ([], None, None), rtype


@pytest.mark.asyncio
async def test_address_bulk_edit_records_old_and_new_per_row(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    w = await _ipam(client, db_session)
    ids = [
        await _address(client, w, f"10.64.1.{n}", hostname=f"h{n}", tags={"keep": "1"})
        for n in (10, 11)
    ]
    befores = {i: stored_values(await _row(db_session, IPAddress, i)) for i in ids}
    r = await client.post(
        "/api/v1/ipam/addresses/bulk-edit",
        headers=w["h"],
        json={
            "ip_ids": ids,
            "changes": {
                "description": "bulk",
                "tags": {"env": "prod"},
                "reserved_until": "2027-01-01T00:00:00Z",
                "status": "reserved",
            },
        },
    )
    assert r.status_code == 200, r.text
    for i in ids:
        row = await _assert_update_recorded(
            db_session,
            IPAddress,
            "ip_address",
            i,
            befores[i],
            {"description", "tags", "status", "reserved_until"},
        )
        assert row.old_value["tags"] == {"keep": "1"}
        assert row.new_value["batch_id"] == r.json()["batch_id"]


@pytest.mark.asyncio
async def test_subnet_bulk_edit_keeps_old_tags_as_data(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    w = await _ipam(client, db_session)
    sid = w["subnet"]["id"]
    r = await client.put(
        f"/api/v1/ipam/subnets/{sid}", headers=w["h"], json={"tags": {"keep": "1"}}
    )
    assert r.status_code == 200, r.text
    before = stored_values(await _row(db_session, Subnet, sid))
    r = await client.post(
        "/api/v1/ipam/subnets/bulk-edit",
        headers=w["h"],
        json={"subnet_ids": [sid], "changes": {"tags": {"env": "prod"}, "name": "s"}},
    )
    assert r.status_code == 200, r.text
    row = await _assert_update_recorded(db_session, Subnet, "subnet", sid, before, {"tags"})
    assert row.old_value == {"tags": {"keep": "1"}, AUDIT_INCOMPLETE_KEY: []}
    assert row.changed_fields == ["tags"]


@pytest.mark.asyncio
async def test_nat_update_records_old_and_new(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, _zone = await _setup(db_session)
    r = await client.post(
        "/api/v1/ipam/nat-mappings",
        headers=headers,
        json={"name": "n", "kind": "1to1", "internal_ip": "10.0.0.5", "external_ip": "192.0.2.5"},
    )
    assert r.status_code == 201, r.text
    nid = r.json()["id"]
    before = stored_values(await _row(db_session, NATMapping, nid))
    r = await client.patch(
        f"/api/v1/ipam/nat-mappings/{nid}",
        headers=headers,
        json={"name": "n", "description": "d", "external_ip": "192.0.2.6"},
    )
    assert r.status_code == 200, r.text
    row = await _assert_update_recorded(
        db_session, NATMapping, "nat_mapping", nid, before, {"description", "external_ip"}
    )
    assert row.changed_fields is not None and "name" not in row.changed_fields


# ── permanent deletes ────────────────────────────────────────────────────


@pytest.mark.asyncio
@pytest.mark.parametrize("path", ["single", "bulk", "purge_orphans"])
async def test_address_delete_rows_rebuild_the_address(
    client: AsyncClient, db_session: AsyncSession, path: str
) -> None:
    w = await _ipam(client, db_session)
    aid = await _address(
        client,
        w,
        "10.64.1.10",
        description="printer",
        tags={"env": "prod"},
        mac_address="aa:bb:cc:00:00:09",
    )
    # An orphan keeps the row, so the rebuild below is of the orphaned row.
    if path == "purge_orphans":
        r = await client.delete(f"/api/v1/ipam/addresses/{aid}", headers=w["h"])
        assert r.status_code == 204, r.text
    # Nothing the delete retracts (the DNS link) may be needed to rebuild.
    ip = await _row(db_session, IPAddress, aid)
    ip.hostname = "host1"
    await db_session.commit()
    deleted = _columns(await _row(db_session, IPAddress, aid))
    if path == "single":
        r = await client.delete(f"/api/v1/ipam/addresses/{aid}?permanent=true", headers=w["h"])
        assert r.status_code == 204, r.text
    elif path == "bulk":
        r = await client.post(
            "/api/v1/ipam/addresses/bulk-delete",
            headers=w["h"],
            json={"ip_ids": [aid], "permanent": True},
        )
        assert r.status_code == 200, r.text
    else:
        r = await client.post(
            f"/api/v1/ipam/subnets/{w['subnet']['id']}/orphans/purge",
            headers=w["h"],
            json={"ip_ids": [aid]},
        )
        assert r.status_code == 200, r.text
    db_session.expunge_all()
    audit = (await _audits(db_session, "delete", "ip_address", aid))[-1]
    # Links into rows the same delete removed cannot be restored by id.
    for link in ("dns_record_id", "static_assignment_id"):
        audit.old_value[link] = None
        deleted[link] = None
    await _assert_rebuilds(db_session, IPAddress, deleted, audit)


async def _reservation(client: AsyncClient, db: AsyncSession) -> tuple[dict[str, Any], str, str]:
    h, scope_id = await _scope(client, db)
    r = await client.post(
        f"/api/v1/dhcp/scopes/{scope_id}/statics",
        headers=h,
        json={
            "ip_address": "192.0.2.100",
            "mac_address": "aa:bb:cc:00:00:01",
            "hostname": "a",
            "description": "keep me",
            "tags": {"env": "prod"},
            "options_override": {"dns-servers": ["192.0.2.53"]},
        },
    )
    assert r.status_code == 201, r.text
    return h, scope_id, r.json()["id"]


@pytest.mark.asyncio
async def test_reservation_delete_row_rebuilds_the_reservation(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h, _scope_id, stid = await _reservation(client, db_session)
    deleted = _columns(await _row(db_session, DHCPStaticAssignment, stid))
    r = await client.delete(f"/api/v1/dhcp/statics/{stid}", headers=h)
    assert r.status_code == 204, r.text
    db_session.expunge_all()
    audit = (await _audits(db_session, "delete", "dhcp_static_assignment", stid))[-1]
    # The mirrored IPAM row went with the reservation.
    audit.old_value["ip_address_id"] = None
    deleted["ip_address_id"] = None
    await _assert_rebuilds(db_session, DHCPStaticAssignment, deleted, audit)


@pytest.mark.asyncio
@pytest.mark.parametrize("path", ["address_delete", "status_change"])
async def test_reservation_removed_from_ipam_is_recorded_whole(
    client: AsyncClient, db_session: AsyncSession, path: str
) -> None:
    h, _scope_id, stid = await _reservation(client, db_session)
    deleted = _columns(await _row(db_session, DHCPStaticAssignment, stid))
    aid = deleted["ip_address_id"]
    assert aid is not None
    if path == "address_delete":
        r = await client.delete(f"/api/v1/ipam/addresses/{aid}?permanent=true", headers=h)
        assert r.status_code == 204, r.text
    else:
        r = await client.put(
            f"/api/v1/ipam/addresses/{aid}", headers=h, json={"status": "allocated"}
        )
        assert r.status_code == 200, r.text
    db_session.expunge_all()
    audit = (await _audits(db_session, "delete", "dhcp_static_assignment", stid))[-1]
    assert audit.old_value is not None
    assert set(deleted) <= set(audit.old_value)
    assert audit.old_value["options_override"] == deleted["options_override"]
    audit.old_value["ip_address_id"] = None
    deleted["ip_address_id"] = None
    deleted["modified_at"] = datetime.fromisoformat(audit.old_value["modified_at"])
    await _assert_rebuilds(db_session, DHCPStaticAssignment, deleted, audit)


@pytest.mark.asyncio
async def test_pool_delete_row_rebuilds_the_pool(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h, scope_id = await _scope(client, db_session)
    r = await client.post(
        f"/api/v1/dhcp/scopes/{scope_id}/pools",
        headers=h,
        json={"name": "p", "start_ip": "192.0.2.10", "end_ip": "192.0.2.50"},
    )
    assert r.status_code == 201, r.text
    pid = r.json()["id"]
    deleted = _columns(await _row(db_session, DHCPPool, pid))
    r = await client.delete(f"/api/v1/dhcp/pools/{pid}", headers=h)
    assert r.status_code == 204, r.text
    db_session.expunge_all()
    audit = (await _audits(db_session, "delete", "dhcp_pool", pid))[-1]
    await _assert_rebuilds(db_session, DHCPPool, deleted, audit)


@pytest.mark.asyncio
@pytest.mark.parametrize("path", ["single", "bulk"])
async def test_record_permanent_delete_row_rebuilds_the_record(
    client: AsyncClient, db_session: AsyncSession, path: str
) -> None:
    headers, zone = await _setup(db_session)
    base = f"/api/v1/dns/groups/{zone.group_id}/zones/{zone.id}/records"
    r = await client.post(
        base,
        headers=headers,
        json={"name": "mx", "record_type": "MX", "value": "mail.example.", "priority": 7},
    )
    assert r.status_code == 201, r.text
    rid = r.json()["id"]
    deleted = _columns(await _row(db_session, DNSRecord, rid))
    if path == "single":
        r = await client.delete(f"{base}/{rid}?permanent=true", headers=headers)
        assert r.status_code == 204, r.text
    else:
        r = await client.post(
            f"{base}/bulk-delete?permanent=true", headers=headers, json={"record_ids": [rid]}
        )
        assert r.status_code == 200, r.text
    db_session.expunge_all()
    audit = (await _audits(db_session, "delete", "dns_record", rid))[-1]
    await _assert_rebuilds(db_session, DNSRecord, deleted, audit)


@pytest.mark.asyncio
async def test_a_record_too_long_to_keep_says_so(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, zone = await _setup(db_session)
    base = f"/api/v1/dns/groups/{zone.group_id}/zones/{zone.id}/records"
    r = await client.post(
        base,
        headers=headers,
        json={"name": "long", "record_type": "TXT", "value": "x" * (AUDIT_VALUE_MAX_CHARS + 10)},
    )
    assert r.status_code == 201, r.text
    rid = r.json()["id"]
    r = await client.delete(f"{base}/{rid}?permanent=true", headers=headers)
    assert r.status_code == 204, r.text
    audit = (await _audits(db_session, "delete", "dns_record", rid))[-1]
    assert audit.old_value is not None
    assert audit.old_value[AUDIT_INCOMPLETE_KEY] == ["value"]


@pytest.mark.asyncio
async def test_an_edit_reaching_a_trashed_reservation_records_old_and_new(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h, _subnet_id, _scope_id, row_id = await _setup_trashed(client, db_session)
    r = await client.put(
        f"/api/v1/ipam/addresses/{row_id}",
        headers=h,
        json={"mac_address": "aa:bb:cc:dd:ee:99", "hostname": "host-2"},
    )
    assert r.status_code == 200, r.text
    row = (await _audits(db_session, "update", "dhcp_static_assignment"))[-1]
    assert row.changed_fields is not None and row.old_value is not None
    assert {"mac_address", "hostname"} <= set(row.changed_fields)
    assert set(row.old_value) == {*row.changed_fields, AUDIT_INCOMPLETE_KEY}
    assert row.new_value is not None and row.new_value["hostname"] == "host-2"
    assert row.new_value["in_trash"] is True


# ── what a later undo relies on ──────────────────────────────────────────


@pytest.mark.parametrize(
    ("kind", "model", "rtype", "hook"),
    [
        ("space", IPSpace, "ip_space", "_assert_dns_groups_exist"),
        ("block", IPBlock, "ip_block", "_assert_dns_groups_exist"),
        ("subnet", Subnet, "subnet", "_assert_dns_groups_exist"),
        ("address", IPAddress, "ip_address", "_require_ip_writable"),
    ],
)
@pytest.mark.asyncio
async def test_a_change_committed_by_another_session_is_not_attributed_to_this_edit(
    client: AsyncClient,
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    kind: str,
    model: type,
    rtype: str,
    hook: str,
) -> None:
    w = await _ipam(client, db_session)
    if kind == "address":
        rid = await _address(client, w, "10.64.1.10")
        url = f"/api/v1/ipam/addresses/{rid}"
    else:
        rid = w[kind]["id"]
        url = f"/api/v1/ipam/{kind}s/{rid}"
    original = getattr(ipam_router, hook)

    async def _then_someone_else_saves(*args: Any, **kwargs: Any) -> Any:
        out = await original(*args, **kwargs)
        async with _TestSessionLocal() as other:
            await other.execute(
                update(model).where(model.id == uuid.UUID(rid)).values(description="theirs")
            )
            await other.commit()
        return out

    monkeypatch.setattr(ipam_router, hook, _then_someone_else_saves)
    r = await client.put(url, headers=w["h"], json={"tags": {"mine": "1"}})
    assert r.status_code == 200, r.text
    row = (await _audits(db_session, "update", rtype, rid))[-1]
    assert row.changed_fields == ["tags"]

    # The same field: the old value is the one this save really replaced.
    r = await client.put(url, headers=w["h"], json={"description": "mine"})
    assert r.status_code == 200, r.text
    row = (await _audits(db_session, "update", rtype, rid))[-1]
    assert row.old_value["description"] == "theirs"


@pytest.mark.asyncio
async def test_bulk_edits_record_the_value_as_stored(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """A later undo compares the live value with ``new_value``."""
    w = await _ipam(client, db_session)
    aid = await _address(client, w, "10.64.1.10")
    r = await client.post(
        "/api/v1/ipam/addresses/bulk-edit",
        headers=w["h"],
        json={
            "ip_ids": [aid],
            "changes": {"status": "reserved", "reserved_until": "2027-01-01T05:00:00+05:00"},
        },
    )
    assert r.status_code == 200, r.text
    row = (await _audits(db_session, "update", "ip_address", aid))[-1]
    live = await _row(db_session, IPAddress, aid)
    assert row.new_value["reserved_until"] == audit_value(live.reserved_until)


@pytest.mark.asyncio
async def test_a_new_row_says_its_values_were_checked_even_when_all_are_whole(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """Rows written before #883 have no ``_incomplete_fields`` key, so its
    presence is what tells a later undo the old values are whole."""
    w = await _ipam(client, db_session)
    aid = await _address(client, w, "10.64.1.10")
    await client.put(f"/api/v1/ipam/addresses/{aid}", headers=w["h"], json={"description": "d"})
    row = (await _audits(db_session, "update", "ip_address", aid))[-1]
    assert row.old_value[AUDIT_INCOMPLETE_KEY] == []
    r = await client.delete(f"/api/v1/ipam/addresses/{aid}", headers=w["h"])
    assert r.status_code == 204, r.text
    row = (await _audits(db_session, "update", "ip_address", aid))[-1]
    assert row.old_value == {"status": "allocated", AUDIT_INCOMPLETE_KEY: []}
    r = await client.delete(f"/api/v1/ipam/addresses/{aid}?permanent=true", headers=w["h"])
    assert r.status_code == 204, r.text
    row = (await _audits(db_session, "delete", "ip_address", aid))[-1]
    assert row.old_value[AUDIT_INCOMPLETE_KEY] == []
