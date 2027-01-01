"""#7584 — the DNSBL sweep keeps the interval saved in the settings."""

from __future__ import annotations

from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from app.celery_app import celery_app
from app.models.settings import PlatformSettings
from app.services import feature_modules
from app.services.dnsbl import sweep as sweep_service
from app.tasks import dnsbl_sweep


def test_beat_asks_often_enough_for_the_shortest_interval() -> None:
    (entry,) = [
        e
        for e in celery_app.conf.beat_schedule.values()
        if e["task"] == "app.tasks.dnsbl_sweep.sweep_dnsbl"
    ]
    assert entry["schedule"].hour == set(range(24))


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("interval", "ago", "runs"),
    [
        (24, timedelta(hours=23), False),
        (24, timedelta(hours=23, minutes=59), True),
        (24, None, True),
        (168, timedelta(days=1), False),
        (168, timedelta(days=9), True),
        (6, timedelta(hours=7), True),
    ],
)
async def test_sweep_waits_for_the_interval(
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    interval: int,
    ago: timedelta | None,
    runs: bool,
) -> None:
    swept: list[int] = []

    async def _run(db: AsyncSession, **_kw: object) -> dict[str, int]:
        swept.append(1)
        return {}

    async def _enabled(*_a: object) -> bool:
        return True

    @asynccontextmanager
    async def _session():
        yield db_session

    monkeypatch.setattr(sweep_service, "run_sweep", _run)
    monkeypatch.setattr(feature_modules, "is_module_enabled", _enabled)
    monkeypatch.setattr(dnsbl_sweep, "task_session", _session)
    last = datetime.now(UTC) - ago if ago is not None else None
    db_session.add(
        PlatformSettings(
            id=1,
            dnsbl_monitoring_enabled=True,
            dnsbl_check_interval_hours=interval,
            dnsbl_sweep_last_run_at=last,
        )
    )
    await db_session.commit()

    await dnsbl_sweep._sweep_async()

    assert bool(swept) is runs
