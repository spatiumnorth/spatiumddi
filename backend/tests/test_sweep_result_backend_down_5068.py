"""#5068 — a no-op beat sweep succeeds while the result backend is down.

Runs ``sweep_proxmox_nodes`` through celery's worker tracer (not ``apply()``,
whose eager mode never stores a result) against a result backend whose every
write raises, the way the Redis Sentinel backend did with no master.
"""

from __future__ import annotations

from typing import Any
from unittest import mock

import pytest
from celery import states
from celery.app.trace import build_tracer
from celery.backends.base import KeyValueStoreBackend
from celery.exceptions import BackendStoreError

import app.tasks.module_gate as module_gate
from app.celery_app import celery_app
from app.tasks.proxmox_sync import sweep_proxmox_nodes


class _DownBackend(KeyValueStoreBackend):
    """A result backend with no master: every read and write raises.

    A store starts with a GET of the task's meta, so ``calls`` counts both."""

    def __init__(self) -> None:
        super().__init__(app=celery_app)
        self.calls = 0

    def _down(self) -> BackendStoreError:
        self.calls += 1
        return BackendStoreError("No master found for 'mymaster'")

    def get(self, key: Any) -> Any:
        raise self._down()

    def mget(self, keys: Any) -> Any:
        raise self._down()

    def set(self, key: Any, value: Any) -> None:
        raise self._down()

    def delete(self, key: Any) -> None:
        raise self._down()


async def _disabled(_module_id: str) -> bool:
    return False


def _run_sweep(backend: _DownBackend) -> Any:
    # The tracer reads ``task.backend`` when it is built; the task object is
    # the registered one, not the module-level proxy (which has no deleter).
    task = celery_app.tasks[sweep_proxmox_nodes.name]
    with (
        mock.patch.object(task, "_backend", backend),
        mock.patch.object(module_gate, "_module_enabled", _disabled),
    ):
        tracer = build_tracer(task.name, task, eager=False, propagate=False, app=celery_app)
        return tracer("5068-sweep", (), {}, {"id": "5068-sweep"})


def test_disabled_sweep_makes_no_result_backend_write() -> None:
    backend = _DownBackend()
    retval, info, _runtime, _ = _run_sweep(backend)
    assert info is None or info.state == states.SUCCESS, info
    assert retval == {"status": "module_disabled", "module": "integrations.proxmox"}
    assert backend.calls == 0


def test_negative_control_stored_result_fails_the_same_sweep() -> None:
    # The same run with results stored is what #5068 reported: the write
    # raises and the no-op sweep is recorded as a failure.
    backend = _DownBackend()
    task = celery_app.tasks[sweep_proxmox_nodes.name]
    with mock.patch.object(task, "ignore_result", False):
        with pytest.raises(BackendStoreError):
            _run_sweep(backend)
    assert backend.calls > 0
