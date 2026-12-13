"""A kind that cannot list does not answer the archive list with ``[]`` (#5435)."""

from __future__ import annotations

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from tests.test_backup_target_update_bounds import _enc, _headers, _target


@pytest.mark.asyncio
async def test_https_put_archive_list_is_409_not_empty(
    client: AsyncClient, db_session: AsyncSession
):
    headers = await _headers(db_session)
    t = await _target(
        db_session, "https_put", {"url": "https://203.0.113.5/backups/", "token": _enc("x")}
    )
    res = await client.get(f"/api/v1/backup/targets/{t.id}/archives", headers=headers)
    assert res.status_code == 409, res.text
    assert "cannot list" in res.json()["detail"]


@pytest.mark.asyncio
async def test_listable_kind_still_lists(client: AsyncClient, db_session: AsyncSession, tmp_path):
    headers = await _headers(db_session)
    t = await _target(db_session, "local_volume", {"path": str(tmp_path)})
    res = await client.get(f"/api/v1/backup/targets/{t.id}/archives", headers=headers)
    assert res.status_code == 200, res.text
    assert res.json() == []


@pytest.mark.asyncio
async def test_copilot_tool_says_https_put_cannot_list(db_session: AsyncSession):
    from app.models.auth import User
    from app.services.ai.tools.backup import (
        ListBackupArchivesArgs,
        list_backup_archives_at_target,
    )

    await _headers(db_session)
    user = (await db_session.execute(select(User))).scalars().first()
    t = await _target(
        db_session, "https_put", {"url": "https://203.0.113.5/backups/", "token": _enc("x")}
    )
    out = await list_backup_archives_at_target(
        db_session, user, ListBackupArchivesArgs(target=str(t.id))
    )
    assert "cannot list" in out["error"]
    assert "archives" not in out
