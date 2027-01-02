"""DNS and DHCP update audit rows record the OLD value too (#883).

A later revert or field-history view reads ``old_value`` / ``new_value`` off
the row, so each update names the fields that moved with their previous and
new values (the IPAM shape), never an unchanged field and never a secret.
"""

from __future__ import annotations

from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.update_nulls import AUDIT_INCOMPLETE_KEY, AUDIT_VALUE_MAX_CHARS, audit_diff
from app.models.audit import AuditLog
from tests.test_dhcp_scope_ddns_inert_2270 import _create, _world
from tests.test_dns_untouched_save_2463 import _setup


async def _last_update(db: AsyncSession, rtype: str) -> AuditLog:
    return (
        (
            await db.execute(
                select(AuditLog)
                .where(AuditLog.action == "update", AuditLog.resource_type == rtype)
                .order_by(AuditLog.timestamp.desc())
                .limit(1)
            )
        )
        .scalars()
        .one()
    )


def test_audit_diff_records_only_changed_fields_old_and_new() -> None:
    out = audit_diff({"a": 1, "b": "x"}, {"a": 2, "b": "x"})
    assert out == {
        "changed_fields": ["a"],
        "old_value": {"a": 1, AUDIT_INCOMPLETE_KEY: []},
        "new_value": {"a": 2},
    }
    assert audit_diff({"a": 1}, {"a": 1}) == {
        "changed_fields": [],
        "old_value": None,
        "new_value": None,
    }


def test_audit_diff_never_stores_a_secret_value() -> None:
    out = audit_diff(
        {"password": "old-pw", "blob": "x", "tsig_secret": "a"},
        {"password": "new-pw", "blob": "y", "tsig_secret": ""},
        secret={"blob"},
    )
    assert out["changed_fields"] == ["password", "blob", "tsig_secret"]
    assert out["old_value"] is None
    assert out["new_value"] == {"password_set": True, "blob_set": True, "tsig_secret_set": False}
    assert "old-pw" not in repr(out) and "new-pw" not in repr(out)


def test_audit_diff_truncates_a_long_value() -> None:
    long = "v" * (AUDIT_VALUE_MAX_CHARS + 500)
    out = audit_diff({"value": "short"}, {"value": long})
    assert out["old_value"] == {"value": "short", AUDIT_INCOMPLETE_KEY: []}
    stored = out["new_value"]["value"]
    assert len(stored) < len(long)
    assert stored.startswith("v" * AUDIT_VALUE_MAX_CHARS) and "truncated" in stored


@pytest.mark.asyncio
async def test_record_update_records_old_and_new(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, zone = await _setup(db_session)
    base = f"/api/v1/dns/groups/{zone.group_id}/zones/{zone.id}/records"
    r = await client.post(
        base,
        headers=headers,
        json={"name": "www", "record_type": "A", "value": "10.98.1.10", "ttl": 300},
    )
    assert r.status_code == 201, r.text
    rid = r.json()["id"]
    r = await client.put(
        f"{base}/{rid}",
        headers=headers,
        json={"name": "www", "record_type": "A", "value": "10.98.1.11", "ttl": 300},
    )
    assert r.status_code == 200, r.text
    row = await _last_update(db_session, "dns_record")
    assert row.changed_fields == ["value"]
    assert row.old_value == {"value": "10.98.1.10", AUDIT_INCOMPLETE_KEY: []}
    assert row.new_value == {"value": "10.98.1.11"}


@pytest.mark.asyncio
async def test_zone_update_records_old_and_new(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, zone = await _setup(db_session)
    r = await client.put(
        f"/api/v1/dns/groups/{zone.group_id}/zones/{zone.id}",
        headers=headers,
        json={"ttl": 7200, "primary_ns": zone.primary_ns},
    )
    assert r.status_code == 200, r.text
    row = await _last_update(db_session, "dns_zone")
    assert row.changed_fields == ["ttl"]
    assert row.old_value == {"ttl": 3600, AUDIT_INCOMPLETE_KEY: []}
    assert row.new_value == {"ttl": 7200}


@pytest.mark.asyncio
async def test_view_update_records_old_and_new(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, zone = await _setup(db_session)
    base = f"/api/v1/dns/groups/{zone.group_id}/views"
    r = await client.post(base, headers=headers, json={"name": "internal", "order": 1})
    assert r.status_code in (200, 201), r.text
    vid = r.json()["id"]
    r = await client.put(f"{base}/{vid}", headers=headers, json={"recursion": False, "order": 1})
    assert r.status_code == 200, r.text
    row = await _last_update(db_session, "dns_view")
    assert row.changed_fields == ["recursion"]
    assert row.old_value == {"recursion": True, AUDIT_INCOMPLETE_KEY: []}
    assert row.new_value == {"recursion": False}


@pytest.mark.asyncio
async def test_server_group_options_update_records_old_and_new(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, zone = await _setup(db_session)
    url = f"/api/v1/dns/groups/{zone.group_id}/options"
    before = (await client.get(url, headers=headers)).json()
    r = await client.put(
        url, headers=headers, json={"recursion_enabled": not before["recursion_enabled"]}
    )
    assert r.status_code == 200, r.text
    row = await _last_update(db_session, "dns_server_options")
    assert row.changed_fields == ["recursion_enabled"]
    assert row.old_value == {
        "recursion_enabled": before["recursion_enabled"],
        AUDIT_INCOMPLETE_KEY: [],
    }
    assert row.new_value == {"recursion_enabled": not before["recursion_enabled"]}


@pytest.mark.asyncio
async def test_tsig_key_update_records_old_and_new_without_the_secret(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, zone = await _setup(db_session)
    base = f"/api/v1/dns/groups/{zone.group_id}/tsig-keys"
    r = await client.post(base, headers=headers, json={"name": "k1", "algorithm": "hmac-sha256"})
    assert r.status_code in (200, 201), r.text
    kid = r.json()["id"]
    r = await client.put(
        f"{base}/{kid}",
        headers=headers,
        json={"name": "k1", "algorithm": "hmac-sha512"},
    )
    assert r.status_code == 200, r.text
    row = await _last_update(db_session, "dns_tsig_key")
    assert row.old_value == {"algorithm": "hmac-sha256", AUDIT_INCOMPLETE_KEY: []}
    assert row.new_value == {"algorithm": "hmac-sha512"}
    assert "secret" not in repr((row.old_value, row.new_value))


async def _scope(client: AsyncClient, db: AsyncSession) -> tuple[dict[str, Any], str]:
    h, subnet, grp, _ = await _world(db)
    r = await _create(client, h, subnet, grp, lease_time=3600, description="d")
    assert r.status_code in (200, 201), r.text
    return h, r.json()["id"]


@pytest.mark.asyncio
async def test_dhcp_scope_update_records_old_and_new(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h, sid = await _scope(client, db_session)
    r = await client.put(
        f"/api/v1/dhcp/scopes/{sid}", headers=h, json={"lease_time": 7200, "description": "d"}
    )
    assert r.status_code == 200, r.text
    row = await _last_update(db_session, "dhcp_scope")
    assert row.changed_fields == ["lease_time"]
    assert row.old_value == {"lease_time": 3600, AUDIT_INCOMPLETE_KEY: []}
    assert row.new_value == {"lease_time": 7200}


@pytest.mark.asyncio
async def test_dhcp_pool_and_static_update_record_old_and_new(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h, sid = await _scope(client, db_session)
    r = await client.post(
        f"/api/v1/dhcp/scopes/{sid}/pools",
        headers=h,
        json={"name": "p", "start_ip": "192.0.2.10", "end_ip": "192.0.2.50"},
    )
    assert r.status_code == 201, r.text
    pid = r.json()["id"]
    r = await client.put(
        f"/api/v1/dhcp/pools/{pid}", headers=h, json={"name": "p", "end_ip": "192.0.2.60"}
    )
    assert r.status_code == 200, r.text
    row = await _last_update(db_session, "dhcp_pool")
    assert row.changed_fields == ["end_ip"]
    assert row.old_value == {"end_ip": "192.0.2.50", AUDIT_INCOMPLETE_KEY: []}
    assert row.new_value == {"end_ip": "192.0.2.60"}

    r = await client.post(
        f"/api/v1/dhcp/scopes/{sid}/statics",
        headers=h,
        json={"ip_address": "192.0.2.100", "mac_address": "aa:bb:cc:00:00:01", "hostname": "a"},
    )
    assert r.status_code == 201, r.text
    stid = r.json()["id"]
    r = await client.put(f"/api/v1/dhcp/statics/{stid}", headers=h, json={"hostname": "b"})
    assert r.status_code == 200, r.text
    row = await _last_update(db_session, "dhcp_static_assignment")
    assert row.changed_fields == ["hostname"]
    assert row.old_value == {"hostname": "a", AUDIT_INCOMPLETE_KEY: []}
    assert row.new_value == {"hostname": "b"}
