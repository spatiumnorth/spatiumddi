"""A daemon started from an older cached bundle catches up (#7311).

Each engine of an appliance keeps its own state directory, and both register
as one server. The engine that is switched back renders its old cache; the
record ops of the meantime were acked by the other engine's agent, and in a
group without views records do not move the structural etag.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from spatium_dns_agent import sync
from spatium_dns_agent.cache import commit_config, ensure_layout, load_config, save_config
from spatium_dns_agent.config_apply import STATUS_OK, STATUS_REVERTED, ApplyStatus
from spatium_dns_agent.drivers.base import DriverBase
from spatium_dns_agent.sync import SyncLoop


def _bundle(etag: str, serial: int = 1, structural: str = "s1") -> dict[str, Any]:
    return {
        "etag": etag,
        "structural_etag": structural,
        "zones": [{"name": "corp.test.", "serial": serial, "records": []}],
    }


class _Driver(DriverBase):
    def __init__(self, state_dir: Path):
        super().__init__(state_dir)
        self.applied: list[str] = []
        self.ops: list[str] = []
        self.fail: set[str] = set()

    def render(self, bundle: dict[str, Any]) -> None:
        if bundle["etag"] in self.fail:
            raise RuntimeError("render boom")

    def validate(self) -> None:
        return None

    def swap_and_reload(self) -> None:
        return None

    def apply_config(self, bundle: dict[str, Any]) -> None:
        super().apply_config(bundle)
        self.applied.append(str(bundle["etag"]))

    def apply_record_op(self, op: dict[str, Any]) -> dict[str, Any] | None:
        self.ops.append(str(op["op_id"]))
        return None

    def start_daemon(self) -> None:
        return None

    def daemon_running(self) -> bool:
        return True


class _Heartbeat:
    def __init__(self) -> None:
        self.daemon_status: dict[str, Any] = {}
        self.pending_acks: list[dict[str, Any]] = []
        self.failed_ops_count = 0
        self.config_apply = ApplyStatus()

    def queue_ack(self, ack: Any) -> None:
        self.pending_acks.append(ack)


class _Cfg:
    def __init__(self, state_dir: Path):
        self.state_dir = state_dir
        self.control_plane_url = "http://cp.invalid"
        self.insecure_skip_tls_verify = False
        self.tls_ca_path = None

    def httpx_verify(self) -> bool:
        return True


class _Resp:
    def __init__(self, bundle: dict[str, Any] | None):
        self.status_code = 304 if bundle is None else 200
        self.headers: dict[str, str] = {}
        self._bundle = bundle

    def json(self) -> dict[str, Any]:
        assert self._bundle is not None
        return self._bundle


@pytest.fixture
def start(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Callable[..., Any]:
    """An agent started on the cached ``old`` bundle; ``answer`` is what the
    control plane replies to the next polls (None = 304)."""

    def _start(cached: dict[str, Any] | None = None) -> tuple[SyncLoop, _Driver, list[Any]]:
        ensure_layout(tmp_path)
        cached = cached or _bundle("old")
        save_config(tmp_path, cached, cached["etag"])
        commit_config(tmp_path, cached["etag"])
        answers: list[Any] = []
        monkeypatch.setattr(sync, "get_config", lambda *a, **k: _Resp(answers.pop(0)))
        monkeypatch.setattr(sync, "push_rendered_config", lambda *a: None)
        driver = _Driver(tmp_path)
        loop = SyncLoop(_Cfg(tmp_path), ["tok"], driver, _Heartbeat())  # type: ignore[arg-type]
        assert driver.applied == [cached["etag"]]
        driver.applied.clear()
        return loop, driver, answers

    return _start


def test_newer_records_are_rendered_once(start: Callable[..., Any]) -> None:
    loop, driver, answers = start()
    # Same structure, no ops: only the records and the serial moved.
    answers += [_bundle("new", 5), _bundle("newer", 6)]
    loop._poll_once()
    assert driver.applied == ["new"]
    # From here on record changes arrive as ops, as before.
    loop._poll_once()
    assert driver.applied == ["new"]


@pytest.mark.parametrize("first", [None, _bundle("old")], ids=["304", "same-etag"])
def test_a_confirmed_cache_is_not_rendered_again(
    start: Callable[..., Any], first: dict[str, Any] | None
) -> None:
    loop, driver, answers = start()
    answers += [first, _bundle("new", 2)]
    loop._poll_once()
    loop._poll_once()
    assert driver.applied == []


def test_a_failed_refresh_reverts_and_is_tried_again(
    start: Callable[..., Any], monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    loop, driver, answers = start()
    driver.fail = {"new"}
    answers.append(_bundle("new", 5))
    loop._poll_once()
    assert loop.apply_status.status == STATUS_REVERTED
    # Inside the backoff a record change still flows as ops; no render.
    driver.applied.clear()
    answers.append(
        {**_bundle("newer", 6), "pending_record_ops": [{"op_id": "o1", "zone_name": "corp.test."}]}
    )
    loop._poll_once()
    assert driver.applied == []
    assert driver.ops == ["o1"]
    # Once the backoff has passed, the cache is still behind: render.
    driver.fail = set()
    monkeypatch.setattr(loop._quarantine, "retry_at", 0.0)
    answers.append(_bundle("newer", 6))
    loop._poll_once()
    assert driver.applied == ["newer"]
    assert loop.apply_status.status == STATUS_OK
    assert load_config(tmp_path)[1] == "newer"


def test_a_quiet_poll_between_does_not_end_the_catch_up(
    start: Callable[..., Any], monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    loop, driver, answers = start()
    driver.fail = {"new"}
    answers.append(_bundle("new", 5))
    loop._poll_once()
    answers.append(
        {**_bundle("newer", 6), "pending_record_ops": [{"op_id": "o1", "zone_name": "corp.test."}]}
    )
    loop._poll_once()
    driver.applied.clear()
    # A 304 for the bundle whose record change went out as an op, twice.
    answers += [None, None]
    loop._poll_once()
    loop._poll_once()
    assert driver.applied == []
    driver.fail = set()
    monkeypatch.setattr(loop._quarantine, "retry_at", 0.0)
    answers.append(_bundle("newer", 6))
    loop._poll_once()
    assert driver.applied == ["newer"]
    assert loop.apply_status.status == STATUS_OK
    assert not loop._quarantine.retry_due()


def test_the_last_known_good_boot_is_refreshed_too(
    start: Callable[..., Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ensure_layout(tmp_path)
    save_config(tmp_path, _bundle("good"), "good")
    commit_config(tmp_path, "good")
    save_config(tmp_path, _bundle("bad", structural="broken"), "bad")
    answers: list[Any] = [_bundle("new", 5)]
    monkeypatch.setattr(sync, "get_config", lambda *a, **k: _Resp(answers.pop(0)))
    monkeypatch.setattr(sync, "push_rendered_config", lambda *a: None)
    driver = _Driver(tmp_path)
    driver.fail = {"bad"}
    loop = SyncLoop(_Cfg(tmp_path), ["tok"], driver, _Heartbeat())  # type: ignore[arg-type]
    assert driver.applied == ["good"]
    loop._poll_once()
    assert driver.applied == ["good", "new"]
