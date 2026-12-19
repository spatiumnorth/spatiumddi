"""Recent reconciler errors lists an ordinary failed sync (#5437)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.audit import AuditLog

from .test_rollup_reads_follow_grants import _grant
from .test_rollup_reads_follow_grants import _headers as _role_headers
from .test_tailscale_token_expiry_2138 import _db_tenant, _headers, _settings, _space


async def _grant_headers(db: AsyncSession, resource_type: str) -> dict[str, str]:
    h = await _role_headers(db, permissions=_grant("read", resource_type))
    await db.commit()
    return h


async def _errors(client: AsyncClient, h: dict[str, str]) -> list[dict]:
    r = await client.get("/api/v1/dashboards/integrations/summary", headers=h)
    assert r.status_code == 200
    return r.json()["recent_errors"]


@pytest.mark.asyncio
async def test_failed_sync_without_audit_row_is_listed(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _headers(db_session)
    space = await _space(db_session)
    t = await _db_tenant(db_session, space, error="connection refused")
    t.last_synced_at = datetime.now(UTC)
    await db_session.commit()

    rows = await _errors(client, h)
    assert [(e["integration"], e["target_id"], e["error_detail"]) for e in rows] == [
        ("tailscale_tenant", str(t.id), "connection refused")
    ]


@pytest.mark.asyncio
async def test_disabled_and_healthy_targets_are_not_listed(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _headers(db_session)
    space = await _space(db_session)
    await _db_tenant(db_session, space, error="old", enabled=False)
    await _db_tenant(db_session, space)
    await db_session.commit()
    assert await _errors(client, h) == []


@pytest.mark.asyncio
async def test_crash_audit_row_and_target_error_are_one_entry(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _headers(db_session)
    space = await _space(db_session)
    t = await _db_tenant(db_session, space, error="boom")
    t.last_synced_at = datetime.now(UTC)
    db_session.add(
        AuditLog(
            user_display_name="system",
            auth_source="system",
            action="sync",
            resource_type="tailscale_tenant",
            resource_id=str(t.id),
            resource_display=t.name,
            result="error",
            error_detail="boom",
        )
    )
    await db_session.commit()
    assert len(await _errors(client, h)) == 1


@pytest.mark.asyncio
async def test_target_of_a_disabled_module_is_not_listed(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    # The module is off: its card is hidden and no sync will clear the error.
    h = await _headers(db_session)
    space = await _space(db_session)
    t = await _db_tenant(db_session, space, error="connection refused")
    t.last_synced_at = datetime.now(UTC)
    await _settings(db_session, tailscale=False)
    await db_session.commit()
    assert await _errors(client, h) == []


@pytest.mark.asyncio
async def test_older_crash_row_does_not_hide_the_current_failure(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _headers(db_session)
    space = await _space(db_session)
    t = await _db_tenant(db_session, space, error="connection refused")
    now = datetime.now(UTC)
    t.last_synced_at = now
    db_session.add(
        AuditLog(
            timestamp=now - timedelta(hours=1),
            user_display_name="system",
            auth_source="system",
            action="sync",
            resource_type="tailscale_tenant",
            resource_id=str(t.id),
            resource_display=t.name,
            result="error",
            error_detail="RuntimeError: boom",
        )
    )
    await db_session.commit()
    rows = await _errors(client, h)
    assert rows[0]["id"] == f"target:{t.id}"
    assert [e["error_detail"] for e in rows] == ["connection refused", "RuntimeError: boom"]


@pytest.mark.asyncio
async def test_target_errors_follow_the_callers_read_grants(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    await _headers(db_session)  # turns the Tailscale module on
    space = await _space(db_session)
    t = await _db_tenant(db_session, space, error="connection refused")
    t.last_synced_at = datetime.now(UTC)
    await db_session.commit()

    k8s_reader = await _grant_headers(db_session, "kubernetes_cluster")
    assert await _errors(client, k8s_reader) == []
    ts_reader = await _grant_headers(db_session, "tailscale_tenant")
    assert [e["target_id"] for e in await _errors(client, ts_reader)] == [str(t.id)]
