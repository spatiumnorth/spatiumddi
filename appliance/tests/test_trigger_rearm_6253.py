"""#6253 — a trigger the ``.path`` watch missed is noticed and its runner started.

A trigger written during a ``systemctl daemon-reload`` is never seen by a
``PathChanged=`` unit. ``spatiumddi-trigger-rearm`` runs from a timer and starts
such a runner, and first its path unit when that has failed (#6610). These tests
run it against the shipped ``.path`` units and a fake ``systemctl``.

    python3 -m pytest appliance/tests/test_trigger_rearm_6253.py -v
"""

from __future__ import annotations

import os
import subprocess
import time
from datetime import UTC, datetime
from importlib.machinery import SourceFileLoader
from importlib.util import module_from_spec, spec_from_loader
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1] / "mkosi.extra"
UNIT_DIR = ROOT / "etc/systemd/system"
SCRIPT = ROOT / "usr/local/bin/spatiumddi-trigger-rearm"


def _shipped() -> dict[str, tuple[str, list[tuple[str, str]]]]:
    """``path unit -> (service, [(watched path, kind)])`` as shipped."""
    units = {}
    for unit in sorted(UNIT_DIR.glob("spatium*.path")):
        service, watches = unit.stem + ".service", []
        for line in unit.read_text(encoding="utf-8").splitlines():
            key, _, value = line.partition("=")
            if key == "Unit":
                service = value
            elif key.startswith("Path"):
                watches.append((value, key))
        units[unit.name] = (service, watches)
    return units


def _with(wanted: str) -> dict[str, tuple[str, list[str]]]:
    return {
        name: (service, [p for p, _k in watches])
        for name, (service, watches) in _shipped().items()
        if any(kind == wanted for _p, kind in watches)
    }


PATH_CHANGED = _with("PathChanged")
GLOB = _with("PathExistsGlob")


class Node:
    def __init__(self, root: Path, module) -> None:
        self.root = root
        self.module = module
        self.state: dict[str, str] = {}
        self.started_at: dict[str, float] = {}
        self.started: list[str] = []
        self.calls: list[tuple[str, ...]] = []
        self.path_state = "active"
        self.path_file = "enabled"
        self.broken: set[str] = set()
        self.queued: set[str] = set()

    def local(self, path: str) -> Path:
        return self.root / "fs" / path.lstrip("/")

    def write(self, path: str, age: float) -> Path:
        target = self.local(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("x\n")
        os.utime(target, (time.time() - age, time.time() - age))
        return target

    def systemctl(self, verb: str, *args: str) -> str:
        self.calls.append((verb, *args))
        if verb == "start":
            if args[-1] in self.broken:
                raise subprocess.CalledProcessError(1, ["systemctl", verb, *args])
            self.started.append(args[-1])
            return ""
        unit = args[0]
        if unit.endswith(".path"):
            return f"ActiveState={self.path_state}\nUnitFileState={self.path_file}\n"
        stamp = ""
        if unit in self.started_at:
            when = datetime.fromtimestamp(self.started_at[unit], UTC)
            stamp = when.strftime("%a %Y-%m-%d %H:%M:%S.%f UTC")
        return (
            f"ActiveState={self.state.get(unit, 'inactive')}\n"
            f"InactiveExitTimestamp={stamp}\n"
            f"Job={'1234' if unit in self.queued else ''}\n"
        )

    def tick(self) -> list[str]:
        self.started = []
        assert self.module.main([]) == 0
        return self.started

    def boot(self) -> None:
        assert self.module.main(["--boot"]) == 0


@pytest.fixture()
def node(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Node:
    loader = SourceFileLoader("trigger_rearm", str(SCRIPT))
    module = module_from_spec(spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    n = Node(tmp_path, module)
    monkeypatch.setattr(module, "RUN_DIR", tmp_path / "run")
    monkeypatch.setattr(module, "systemctl", n.systemctl)
    monkeypatch.setattr(module, "boot_time", lambda: time.time() - 3600)
    # The script reads the shipped unit files; point them at the fake fs.
    units = tmp_path / "units"
    units.mkdir()
    for unit in UNIT_DIR.glob("spatium*.path"):
        text = unit.read_text(encoding="utf-8").replace("=/var/", f"={n.local('/var')}/")
        (units / unit.name).write_text(text)
    monkeypatch.setattr(module, "UNIT_DIR", units)
    return n


JOIN = "/var/lib/spatiumddi/release-state/cluster-join-pending"
JOIN_UNIT = "spatiumddi-cluster-join.service"


def test_the_path_units_under_test_are_all_of_them() -> None:
    assert len(PATH_CHANGED) >= 24
    assert "spatiumddi-cluster-join.path" in PATH_CHANGED
    assert len(GLOB) >= 2
    assert PATH_CHANGED.keys() | GLOB.keys() == _shipped().keys()


@pytest.mark.parametrize(
    ("unit", "path"),
    [(unit, path) for unit, (_s, paths) in PATH_CHANGED.items() for path in paths],
)
def test_a_missed_trigger_starts_the_runner_of_every_unit(node: Node, unit: str, path: str) -> None:
    node.boot()
    node.write(path, age=45)
    assert node.tick() == [PATH_CHANGED[unit][0]]


def test_a_fresh_trigger_is_left_to_the_watch(node: Node) -> None:
    node.boot()
    node.write(JOIN, age=5)
    assert node.tick() == []


@pytest.mark.parametrize("state", ["activating", "active", "deactivating", "reloading"])
def test_a_runner_at_work_is_not_started_again(node: Node, state: str) -> None:
    node.boot()
    node.write(JOIN, age=600)
    node.state[JOIN_UNIT] = state
    assert node.tick() == []


def test_a_runner_waiting_to_start_is_not_started_again(node: Node) -> None:
    """The k3s token publisher waits on k3s.service: the watch did its job."""
    node.boot()
    node.write(JOIN, age=600)
    node.queued.add(JOIN_UNIT)
    assert node.tick() == []
    node.queued.clear()
    assert node.tick() == [JOIN_UNIT]


def test_a_trigger_its_runner_already_saw_is_not_run_again(node: Node) -> None:
    """Left in place, stopped by a cancel, or failed: it was picked up."""
    node.boot()
    node.write(JOIN, age=600)
    node.started_at[JOIN_UNIT] = time.time() - 599
    assert node.tick() == []


def test_a_run_older_than_the_trigger_does_not_count(node: Node) -> None:
    node.boot()
    node.write(JOIN, age=45)
    node.started_at[JOIN_UNIT] = time.time() - 300
    assert node.tick() == [JOIN_UNIT]


@pytest.mark.parametrize(
    "path",
    [
        "/var/lib/spatiumddi/release-state/reboot-pending",
        "/var/lib/spatiumddi/release-state/reboot-pending-fleet",
        "/var/lib/spatiumddi/release-state/slot-set-next-boot-pending",
    ],
)
def test_a_trigger_left_by_an_earlier_boot_is_not_started(node: Node, path: str) -> None:
    left = node.write(path, age=45)  # newer than btime: the record decides
    node.boot()
    assert node.tick() == []
    # Written again in this boot, it is a new request.
    os.utime(left, (time.time() - 40, time.time() - 40))
    assert len(node.tick()) == 1


def test_the_boot_record_is_taken_once(node: Node) -> None:
    node.boot()
    node.write(JOIN, age=45)
    node.boot()
    assert node.tick() == [JOIN_UNIT]


def test_without_the_boot_record_the_boot_time_decides(node: Node) -> None:
    node.write(JOIN, age=7200)
    assert node.tick() == []
    node.write(JOIN, age=45)
    assert node.tick() == [JOIN_UNIT]


def test_a_runner_that_cannot_start_is_not_retried_for_good(node: Node) -> None:
    node.boot()
    node.write(JOIN, age=45)
    assert [len(node.tick()) for _ in range(5)] == [1, 1, 1, 0, 0]


def test_a_symlink_is_not_a_trigger(node: Node) -> None:
    node.boot()
    target = node.write("/var/lib/elsewhere", age=45)
    link = node.local(JOIN)
    link.parent.mkdir(parents=True, exist_ok=True)
    link.symlink_to(target)
    assert node.tick() == []


def test_an_idle_node_costs_no_systemctl(node: Node) -> None:
    node.boot()
    assert node.tick() == []
    assert node.calls == []


def test_a_trigger_left_in_place_is_asked_about_once(node: Node) -> None:
    """The k3s token stays for good; the timer must not query it every 20 s."""
    node.boot()
    node.write(JOIN, age=600)
    node.started_at[JOIN_UNIT] = time.time() - 599
    node.tick()
    node.calls.clear()
    assert node.tick() == []
    assert node.calls == []


def test_a_stopped_path_unit_starts_nothing(node: Node) -> None:
    node.boot()
    node.write(JOIN, age=45)
    node.path_state = "inactive"
    assert node.tick() == []


@pytest.mark.parametrize(
    ("unit", "path"),
    [(unit, path) for unit, (_s, paths) in PATH_CHANGED.items() for path in paths],
)
def test_a_failed_path_unit_is_started_again_and_then_its_runner(
    node: Node, unit: str, path: str
) -> None:
    """#6610: with no inotify instance left it fails as its runner ends."""
    node.boot()
    node.path_state = "failed"
    node.write(path, age=45)
    assert node.tick() == [unit, PATH_CHANGED[unit][0]]


JOIN_PATH = "spatiumddi-cluster-join.path"


def test_the_runner_starts_when_its_path_unit_cannot(node: Node) -> None:
    """The instances are still used up. The runner needs none."""
    node.boot()
    node.path_state = "failed"
    node.broken.add(JOIN_PATH)
    node.write(JOIN, age=45)
    assert node.tick() == [JOIN_UNIT]
    assert ("start", JOIN_PATH) in node.calls


@pytest.mark.parametrize("file_state", ["disabled", "masked", "masked-runtime"])
def test_a_failed_path_unit_that_was_switched_off_stays_off(node: Node, file_state: str) -> None:
    node.boot()
    node.path_state, node.path_file = "failed", file_state
    node.write(JOIN, age=45)
    assert node.tick() == []


def test_a_failed_path_unit_waits_for_a_trigger(node: Node) -> None:
    """Looking for failed units every 20 s would cost a ``systemctl`` each time."""
    node.boot()
    node.path_state = "failed"
    assert node.tick() == []
    assert node.calls == []


def test_a_failed_path_unit_is_started_for_a_trigger_left_in_place(node: Node) -> None:
    """The k3s token stays for good. Its runner is not run again."""
    node.boot()
    node.path_state = "failed"
    node.write(JOIN, age=600)
    node.started_at[JOIN_UNIT] = time.time() - 599
    assert node.tick() == [JOIN_PATH]
    assert node.tick() == []


@pytest.mark.parametrize("unit", GLOB)
def test_a_failed_glob_unit_is_all_that_is_started(node: Node, unit: str) -> None:
    """It sees a request that is already there, and starts its runner itself."""
    node.boot()
    for pattern in GLOB[unit][1]:
        node.write(pattern.replace("*", "one"), age=45)
    assert node.tick() == []  # up, it needs no help
    node.path_state = "failed"
    assert [node.tick() for _ in range(5)] == [[unit], [unit], [unit], [], []]


@pytest.mark.parametrize("unit", GLOB)
def test_a_request_left_by_an_earlier_boot_starts_no_glob_unit(node: Node, unit: str) -> None:
    node.write(GLOB[unit][1][0].replace("*", "one"), age=45)
    node.boot()
    node.path_state = "failed"
    assert node.tick() == []


def test_one_unreadable_unit_does_not_stop_the_others(
    node: Node, monkeypatch: pytest.MonkeyPatch
) -> None:
    def systemctl(verb: str, *args: str) -> str:
        if verb == "show" and args[0] == "spatiumddi-apt-reload.service":
            raise OSError("boom")
        return node.systemctl(verb, *args)

    monkeypatch.setattr(node.module, "systemctl", systemctl)
    node.boot()
    node.write("/var/lib/spatiumddi/release-state/apt-config-pending", age=45)
    node.write(JOIN, age=45)
    assert node.tick() == [JOIN_UNIT]
