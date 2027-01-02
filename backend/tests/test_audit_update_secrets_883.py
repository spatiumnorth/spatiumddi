"""Update audit rows never carry a secret by value, however it is nested (#883).

``audit_diff`` keeps the old and the new value of each changed field, so a
credential hidden under an innocent field name (an option dict, free-form
tags, a URL with ``user:pass@``) must not reach the stored row: the row is
forwarded to syslog and webhooks as stored, and the audit viewer redacts only
on read.
"""

from __future__ import annotations

import json
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.update_nulls import audit_diff
from app.models.audit import AuditLog
from app.models.dhcp import (
    DHCPClientClass,
    DHCPMACBlock,
    DHCPPhoneProfile,
    DHCPPool,
    DHCPPXEProfile,
    DHCPScope,
    DHCPServer,
    DHCPServerGroup,
    DHCPStaticAssignment,
)
from app.models.dns import DNSServer, DNSTSIGKey
from app.services.audit_redact import is_secret_field_name
from tests.test_audit_update_old_values_883 import _last_update
from tests.test_dns_untouched_save_2463 import _setup
from tests.test_winrm_settings_round_trip import _dhcp_server, _dns_server, _headers


def test_nested_secret_under_an_innocent_field_is_not_stored() -> None:
    out = audit_diff(
        {"tags": {"api_token": "old-tok", "env": "prod"}, "next": "http://u:oldpw@h/x"},
        {"tags": {"api_token": "new-tok", "env": "dev"}, "next": "http://u:newpw@h/y"},
    )
    text = json.dumps(out)
    for leaked in ("old-tok", "new-tok", "oldpw", "newpw"):
        assert leaked not in text
    assert out["new_value"]["tags"]["env"] == "dev"
    assert out["old_value"]["tags"]["env"] == "prod"


def test_secret_columns_of_every_touched_model_are_flagged() -> None:
    """Walk the touched models: a column whose name says credential is
    recognised by the redaction rule, so audit_diff records ``<col>_set`` only."""
    models = (
        DNSServer,
        DNSTSIGKey,
        DHCPServer,
        DHCPServerGroup,
        DHCPScope,
        DHCPPool,
        DHCPStaticAssignment,
        DHCPClientClass,
        DHCPMACBlock,
        DHCPPhoneProfile,
        DHCPPXEProfile,
    )
    words = ("password", "secret", "token", "credential", "encrypted", "psk", "key")
    seen: list[str] = []
    for model in models:
        for col in model.__table__.columns:
            if col.name.endswith(("_id", "_by")) or col.name in ("id",):
                continue
            if any(w in col.name for w in words):
                seen.append(f"{model.__name__}.{col.name}")
                assert is_secret_field_name(col.name), f"{model.__name__}.{col.name}"
    assert "DNSServer.api_key_encrypted" in seen
    assert "DNSTSIGKey.secret_encrypted" in seen or any("TSIG" in s for s in seen)
    assert any(s.startswith("DHCPServer.credentials_encrypted") for s in seen)


@pytest.mark.asyncio
async def test_zone_tags_secret_is_redacted_in_the_stored_row(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, zone = await _setup(db_session)
    url = f"/api/v1/dns/groups/{zone.group_id}/zones/{zone.id}"
    r = await client.put(url, headers=headers, json={"tags": {"api_token": "tok-one"}})
    assert r.status_code == 200, r.text
    r = await client.put(url, headers=headers, json={"tags": {"api_token": "tok-two", "a": "b"}})
    assert r.status_code == 200, r.text
    row = await _last_update(db_session, "dns_zone")
    text = json.dumps([row.old_value, row.new_value])
    assert "tok-one" not in text and "tok-two" not in text
    assert row.new_value["tags"]["a"] == "b"


async def _server_rows(db: AsyncSession, rtype: str, rid: str) -> list[AuditLog]:
    return list(
        (
            await db.execute(
                select(AuditLog).where(
                    AuditLog.resource_type == rtype,
                    AuditLog.resource_id == rid,
                    AuditLog.action == "update",
                )
            )
        )
        .scalars()
        .all()
    )


def _no_credentials_leak(row: AuditLog) -> None:
    text = json.dumps([row.old_value, row.new_value, row.changed_fields])
    for leaked in ("new-pw", "pw-never-echoed", "svc-ddi", "api-key-123", "api-key-old"):
        assert leaked not in text
    assert "_set_set" not in text and "_updated_set" not in text


@pytest.mark.asyncio
async def test_dns_server_credential_and_api_key_edit_audits_no_secret(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _headers(db_session)
    s = await _dns_server(db_session)
    r = await client.put(
        f"/api/v1/dns/groups/{s.group_id}/servers/{s.id}",
        headers=h,
        json={
            "notes": "renamed",
            "windows_credentials": {"password": "new-pw", "transport": "ntlm"},
        },
    )
    assert r.status_code == 200, r.text
    (row,) = await _server_rows(db_session, "dns_server", str(s.id))
    _no_credentials_leak(row)
    assert "windows_credentials_updated" in row.changed_fields
    assert row.new_value["notes"] == "renamed"
    assert row.new_value["winrm_settings_changed"] == {
        "transport": {"old": "credssp", "new": "ntlm"}
    }

    # A Windows server refuses an API key (#6157), so it is edited on another.
    p = DNSServer(group_id=s.group_id, name="pdns1", driver="powerdns", host="pdns.example")
    db_session.add(p)
    await db_session.commit()
    r = await client.put(
        f"/api/v1/dns/groups/{p.group_id}/servers/{p.id}",
        headers=h,
        json={"api_key": "api-key-123"},
    )
    assert r.status_code == 200, r.text
    (row,) = await _server_rows(db_session, "dns_server", str(p.id))
    _no_credentials_leak(row)
    assert row.new_value["api_key_encrypted_set"] is True


@pytest.mark.asyncio
async def test_dhcp_server_credential_edit_audits_no_secret(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _headers(db_session)
    s: DHCPServer = await _dhcp_server(db_session)
    r = await client.put(
        f"/api/v1/dhcp/servers/{s.id}",
        headers=h,
        json={
            "description": "d2",
            "windows_credentials": {"password": "new-pw", "transport": "ntlm"},
        },
    )
    assert r.status_code == 200, r.text
    (row,) = await _server_rows(db_session, "dhcp_server", str(s.id))
    _no_credentials_leak(row)
    assert row.new_value["description"] == "d2"
    assert row.new_value["windows_credentials_updated"] == ["password", "transport"]


@pytest.mark.asyncio
async def test_unchanged_update_still_writes_an_audit_row_without_a_diff(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, zone = await _setup(db_session)
    url = f"/api/v1/dns/groups/{zone.group_id}/zones/{zone.id}"
    r = await client.put(url, headers=headers, json={"name": zone.name})
    assert r.status_code == 200, r.text
    row = await _last_update(db_session, "dns_zone")
    assert row.changed_fields == []
    assert row.old_value is None and row.new_value is None


@pytest.mark.asyncio
async def test_pdf_report_and_chain_verify_after_old_new_rows(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, zone = await _setup(db_session)
    url = f"/api/v1/dns/groups/{zone.group_id}/zones/{zone.id}"
    r = await client.put(url, headers=headers, json={"ttl": 1234, "tags": {"k": {"n": [1, 2]}}})
    assert r.status_code == 200, r.text
    await db_session.commit()
    r = await client.get("/api/v1/audit/export.pdf", headers=headers)
    assert r.status_code == 200 and r.content.startswith(b"%PDF")
    r = await client.get("/api/v1/audit/integrity", headers=headers)
    assert r.status_code == 200, r.text
    body: dict[str, Any] = r.json()
    assert body["ok"] is True, body
