"""#5068 — beat sweeps store no result; only tasks whose result is read do."""

from __future__ import annotations

import importlib
import pkgutil

import app.tasks as tasks_pkg
from app.celery_app import celery_app

# Task name -> why its result is stored. Add a reason here, not a bare entry.
RESULT_READERS = {
    "app.tasks.oui_update.update_oui_database_now": "polled by GET /settings/oui/refresh/{id}",
}


def _load_all() -> None:
    for m in pkgutil.iter_modules(tasks_pkg.__path__):
        importlib.import_module(f"app.tasks.{m.name}")


def test_beat_scheduled_tasks_ignore_result() -> None:
    _load_all()
    bad = []
    for name, entry in celery_app.conf.beat_schedule.items():
        task_name = entry["task"]
        task = celery_app.tasks[task_name]
        if task.ignore_result == (task_name not in RESULT_READERS):
            continue
        bad.append(f"{name} ({task_name})")
    assert not bad, bad


def test_every_task_ignores_result_except_readers() -> None:
    _load_all()
    stores = {
        n for n, t in celery_app.tasks.items() if n.startswith("app.") and not t.ignore_result
    }
    assert stores == set(RESULT_READERS)
