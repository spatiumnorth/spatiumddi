"""The Data Retention wording says which windows are pruned hourly (#5385).

SettingsPage.tsx and docs/features/SYSTEM_ADMIN.md say the query / activity log
window and the deleted-appliances window are pruned hourly; change these
entries and that text together.
"""

from __future__ import annotations

from app import celery_app as ca


def test_log_prune_is_hourly() -> None:
    sched = ca.celery_app.conf.beat_schedule["log-entries-prune"]["schedule"]
    assert sched.hour == set(range(24))
    assert sched.minute == {5}


def test_revoked_appliance_prune_is_hourly() -> None:
    sched = ca.celery_app.conf.beat_schedule["appliances-prune-revoked"]["schedule"]
    assert sched.run_every.total_seconds() == 3600.0
