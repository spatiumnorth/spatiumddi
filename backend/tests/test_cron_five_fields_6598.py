"""#6598: the cron boxes say five fields, and hold new input to it.

``croniter`` also takes six and seven fields (seconds *last*), and a date
that never comes used to leave the next-run computation as a 500.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from pathlib import Path
from types import ModuleType

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.auth import User
from app.services.backup import schedule as backup_schedule
from app.services.wol_scheduler import schedule as wol_schedule

_REFUSED = [
    pytest.param("0 0 2 * * *", "five fields", id="six-fields"),
    pytest.param("0 0 1 1 * 0 2099", "five fields", id="seven-fields"),
    pytest.param("0 0 31 2 *", "never comes", id="february-31"),
    pytest.param("0 0 31 4,6,9,11 *", "never comes", id="31st-of-short-months"),
]


@pytest.mark.parametrize("module", [backup_schedule, wol_schedule], ids=["backup", "wol"])
@pytest.mark.parametrize(("expression", "words"), _REFUSED)
def test_validate_refuses(module: ModuleType, expression: str, words: str) -> None:
    with pytest.raises(module.InvalidCronExpression, match=words):
        module.validate_cron(expression)


@pytest.mark.parametrize("module", [backup_schedule, wol_schedule], ids=["backup", "wol"])
@pytest.mark.parametrize("expression", ["0 2 * * *", "@daily", "0 0 29 2 *", "0 0 L * *"], ids=str)
def test_validate_accepts(module: ModuleType, expression: str) -> None:
    module.validate_cron(expression)


def test_stored_six_field_schedule_still_runs() -> None:
    """A schedule saved before the upgrade is read as before."""
    after = datetime(2026, 12, 26, tzinfo=UTC)
    midnight_2nd = datetime(2027, 1, 2, tzinfo=UTC)
    assert backup_schedule.compute_next_run("0 0 2 * * *", after=after) == midnight_2nd
    assert wol_schedule.compute_next_run("0 0 2 * * *", "UTC", after=after) == midnight_2nd


async def _token(db: AsyncSession) -> dict[str, str]:
    user = User(
        username=f"admin-{uuid.uuid4().hex[:6]}",
        email=f"{uuid.uuid4().hex[:6]}@example.com",
        display_name="Admin",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    db.add(user)
    await db.commit()
    return {"Authorization": f"Bearer {create_access_token(str(user.id))}"}


@pytest.mark.asyncio
@pytest.mark.usefixtures("backup_confirmed")
@pytest.mark.parametrize(("expression", "words"), _REFUSED)
async def test_api_answers_422_not_500(
    client: AsyncClient, db_session: AsyncSession, tmp_path: Path, expression: str, words: str
) -> None:
    headers = await _token(db_session)
    target = {
        "name": "t",
        "kind": "local_volume",
        "enabled": False,
        "config": {"path": str(tmp_path)},
        "passphrase": "correct horse",
    }
    url = "/api/v1/backup/targets"
    add = await client.post(url, json={**target, "schedule_cron": expression}, headers=headers)
    assert add.status_code == 422, add.text
    assert words in add.text

    made = await client.post(url, json=target, headers=headers)
    assert made.status_code == 201, made.text
    for field in ("schedule_cron", "drill_cron"):
        edit = await client.patch(
            f"{url}/{made.json()['id']}", json={field: expression}, headers=headers
        )
        assert edit.status_code == 422, edit.text
        assert words in edit.text

    wake = await client.post(
        "/api/v1/wake-scheduler/schedules",
        json={
            "name": "w",
            "target_selector": {"mode": "address_tags", "tags": ["wake:nightly"]},
            "schedule_cron": expression,
        },
        headers=headers,
    )
    assert wake.status_code == 422, wake.text
    assert words in wake.text
