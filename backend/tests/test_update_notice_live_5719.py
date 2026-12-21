"""The update notice is compared at read time, not trusted from storage (#5719).

The release check stores ``update_available`` computed by whichever worker
took the task. After a slot upgrade or rollback that can be the other
version, so ``GET /version`` and the platform summary compare the stored
``latest_version`` with the version THIS process runs.
"""

from __future__ import annotations

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.core.versions import update_offered
from app.models.settings import PlatformSettings
from app.services import platform_summary

from ._signed_in import signed_in_headers


async def _stored(db: AsyncSession, latest: str | None, flag: bool) -> None:
    ps = await db.get(PlatformSettings, 1)
    if ps is None:
        ps = PlatformSettings(id=1)
        db.add(ps)
    ps.latest_version = latest
    ps.update_available = flag
    await db.commit()


def _run(monkeypatch: pytest.MonkeyPatch, version: str) -> None:
    monkeypatch.setattr(settings, "version", version)
    monkeypatch.setattr(settings, "app_version", "")


async def test_stale_true_is_corrected_when_running_the_latest(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An older worker stored True; the running version IS the latest."""
    _run(monkeypatch, "1.1.0")
    await _stored(db_session, "1.1.0", True)
    r = await client.get("/api/v1/version", headers=await signed_in_headers(db_session))
    assert r.json()["update_available"] is False


async def test_stale_false_is_corrected_when_running_older(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    _run(monkeypatch, "1.0.3")
    await _stored(db_session, "1.1.0", False)
    r = await client.get("/api/v1/version", headers=await signed_in_headers(db_session))
    assert r.json()["update_available"] is True


async def test_prerelease_is_not_offered_an_older_release(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The drill's shape: 1.1.0-soak.1 stored as offered 1.0.3."""
    _run(monkeypatch, "1.1.0-soak.1")
    await _stored(db_session, "1.0.3", True)
    r = await client.get("/api/v1/version", headers=await signed_in_headers(db_session))
    assert r.json()["update_available"] is False


async def test_platform_summary_compares_live(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def _ok() -> str:
        return "ok"

    monkeypatch.setattr(platform_summary, "_health_verdict", _ok)
    _run(monkeypatch, "1.1.0")
    await _stored(db_session, "1.1.0", True)
    section = await platform_summary._platform(db_session)
    assert section.update_available is False


def test_update_offered_edge_cases() -> None:
    assert update_offered(None, "1.0.0") is False
    assert update_offered("", "dev") is False
    assert update_offered("1.0.1", "dev") is True  # unknown build: offered
    assert update_offered("v1.0.1", "v1.0.0") is True
