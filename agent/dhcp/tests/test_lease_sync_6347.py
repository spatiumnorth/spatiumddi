"""#6347 — a power cut just after Kea's lease-file cleanup left both lease files
empty, because nothing put the new files on the disk.

The power cut itself cannot run here (it was proved on a VM); what is asserted
is which files reach ``fsync``, in which order, and that a failing or hanging
disk costs the agent nothing else.
"""

from __future__ import annotations

import errno
import os
import threading
import time
from pathlib import Path

import pytest
import structlog

from spatium_dhcp_agent import lease_repair, lease_sync
from spatium_dhcp_agent import supervisor as sup_mod
from spatium_dhcp_agent.config import AgentConfig


@pytest.fixture
def synced(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """The name of every file and directory handed to ``fsync``, in order."""
    names: list[str] = []
    real = os.fsync

    def record(fd: int) -> None:
        names.append(Path(os.readlink(f"/proc/self/fd/{fd}")).name)
        real(fd)

    monkeypatch.setattr(os, "fsync", record)
    return names


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    now = [1000.0]
    monkeypatch.setattr(lease_sync.time, "monotonic", lambda: now[0])
    return now


def _append(path: Path, text: str) -> None:
    with path.open("a") as fh:
        fh.write(text + "\n")


def _cleanup(live: Path) -> None:
    """What Kea and kea-lfc do, as far as names and inodes go."""
    rotated = live.with_name(live.name + ".1")
    previous = live.with_name(live.name + ".2")
    completed = live.with_name(live.name + ".completed")
    live.rename(rotated)
    live.write_text("header\n")
    completed.write_text(
        previous.read_text() + rotated.read_text() if previous.exists() else "x\n"
    )
    previous.unlink(missing_ok=True)
    rotated.unlink()
    completed.rename(previous)


def test_a_cleanup_is_put_on_disk_at_once(
    tmp_path: Path, synced: list[str], clock: list[float]
) -> None:
    live = tmp_path / "kea-leases4.csv"
    live.write_text("header\nlease\n")
    sync = lease_sync.LeaseSync([live])
    sync.tick()
    synced.clear()

    _cleanup(live)
    sync.tick()  # no time has passed

    # The compacted file first, then the new live file, then their names, and
    # only then the kept names move (and are made durable too).
    assert synced == [
        "kea-leases4.csv.2",
        "kea-leases4.csv",
        tmp_path.name,
        tmp_path.name,
    ]
    for name in (live.name, live.name + ".2"):
        assert (tmp_path / (name + ".kept")).samefile(tmp_path / name)


def test_a_growing_live_file_is_synced_every_few_seconds_at_most(
    tmp_path: Path, synced: list[str], clock: list[float]
) -> None:
    live = tmp_path / "kea-leases4.csv"
    live.write_text("header\n")
    sync = lease_sync.LeaseSync([live])
    sync.tick()
    synced.clear()

    _append(live, "lease 1")
    sync.tick()
    assert synced == []

    clock[0] += lease_sync.LIVE_SYNC_SECONDS
    sync.tick()
    assert synced == ["kea-leases4.csv"]

    clock[0] += 3600  # nothing written since
    sync.tick()
    assert synced == ["kea-leases4.csv"]


def test_both_families_are_covered_and_a_shared_name_once(
    tmp_path: Path, synced: list[str]
) -> None:
    v4, v6 = tmp_path / "leases4.csv", tmp_path / "leases6.csv"
    v4.write_text("h\n")
    v6.write_text("h\n")
    lease_sync.LeaseSync([v4, v6]).tick()
    assert synced[:3] == ["leases4.csv", "leases6.csv", tmp_path.name]

    synced.clear()
    lease_sync.LeaseSync([v4, v4]).tick()
    assert synced[:2] == ["leases4.csv", tmp_path.name]


def test_missing_files_and_a_missing_directory_are_quiet(
    tmp_path: Path, synced: list[str]
) -> None:
    with structlog.testing.capture_logs() as logs:
        lease_sync.LeaseSync([tmp_path / "nowhere" / "kea-leases4.csv"]).tick()
    assert synced == [] and logs == []


def test_a_file_that_vanishes_between_the_look_and_the_open_is_quiet(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    live = tmp_path / "kea-leases4.csv"
    live.write_text("h\n")
    real_open = os.open

    def gone(path, *args, **kwargs):
        if Path(path) == live:
            live.unlink()
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(os, "open", gone)
    with structlog.testing.capture_logs() as logs:
        lease_sync.LeaseSync([live]).tick()
    assert logs == []


@pytest.mark.parametrize("code", [errno.EROFS, errno.ENOSPC, errno.EIO])
def test_a_failing_disk_is_logged_once_and_recovery_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, clock: list[float], code: int
) -> None:
    live = tmp_path / "kea-leases4.csv"
    live.write_text("h\n")
    broken = [True]
    real = os.fsync

    def fsync(fd: int) -> None:
        if broken[0]:
            raise OSError(code, os.strerror(code))
        real(fd)

    monkeypatch.setattr(os, "fsync", fsync)
    sync = lease_sync.LeaseSync([live])
    with structlog.testing.capture_logs() as logs:
        for i in range(50):
            _append(live, f"lease {i}")
            sync.tick()
            clock[0] += 1
        broken[0] = False
        clock[0] += lease_sync.LIVE_SYNC_SECONDS
        sync.tick()
    assert [entry["event"] for entry in logs] == [
        "kea_lease_file_sync_failed",
        "kea_lease_file_sync_recovered",
    ]


def test_a_hung_fsync_holds_up_only_its_own_thread(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    live = tmp_path / "kea-leases4.csv"
    live.write_text("h\n")
    entered, release = threading.Event(), threading.Event()
    calls: list[int] = []

    def hang(fd: int) -> None:
        calls.append(fd)
        entered.set()
        release.wait(10)

    monkeypatch.setattr(os, "fsync", hang)
    began = time.monotonic()
    stop = lease_sync.start([live])
    try:
        assert time.monotonic() - began < 1
        assert entered.wait(5)
        time.sleep(3 * lease_sync.POLL_SECONDS)
        assert len(calls) == 1  # one at a time
        thread = next(t for t in threading.enumerate() if t.name == "lease-sync")
        assert thread.daemon
    finally:
        stop.set()
        release.set()


def test_the_agent_starts_it_before_waiting_for_the_control_plane(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    class Bootstrapping(Exception):
        pass

    def bootstrap(_cfg: AgentConfig) -> None:
        raise Bootstrapping

    started: list[tuple[Path, ...]] = []
    monkeypatch.setattr(lease_sync, "start", lambda files: started.append(tuple(files)))
    monkeypatch.setattr(sup_mod, "ensure_token", bootstrap)
    monkeypatch.setenv("SPATIUM_API_URL", "http://cp:8000")
    monkeypatch.setenv("SPATIUM_AGENT_KEY", "k" * 64)
    monkeypatch.setenv("AGENT_STATE_DIR", str(tmp_path))
    monkeypatch.setenv("KEA_LEASE_FILE", str(tmp_path / "kea-leases4.csv"))
    cfg = AgentConfig.from_env()

    with pytest.raises(Bootstrapping):
        sup_mod.run(cfg)
    assert started == [(cfg.kea_lease_file, cfg.kea_lease_file_v6)]


HEADER = lease_repair._HEADERS[4].decode() + "\n"


def _files(tmp_path: Path) -> dict[str, str]:
    return {
        p.name: p.read_text()
        for p in tmp_path.iterdir()
        if not p.name.endswith(".kept")
    }


def _before_the_next_look(tmp_path: Path) -> Path:
    """A synced pair of files, then a cleanup the agent has not seen yet."""
    live = tmp_path / "kea-leases4.csv"
    live.write_text(HEADER + "old\n")
    previous = tmp_path / (live.name + ".2")
    previous.write_text(HEADER + "older\n")
    lease_sync.LeaseSync([live]).tick()
    live.rename(tmp_path / (live.name + ".1"))
    live.write_text(HEADER)
    completed = tmp_path / (live.name + ".completed")
    completed.write_text(HEADER + "older\nold\n")
    previous.unlink()
    (tmp_path / (live.name + ".1")).unlink()
    completed.rename(previous)
    return live


@pytest.mark.parametrize("name", [".2", ".completed"])
def test_a_cut_before_the_sync_loses_nothing(tmp_path: Path, name: str) -> None:
    live = _before_the_next_look(tmp_path)
    # What the cut leaves: the names are durable, the new content is not.
    result = tmp_path / (live.name + ".2")
    if name != ".2":
        result = result.rename(tmp_path / (live.name + name))
    result.write_text("")
    live.write_text("")

    reports = lease_repair.check(live, 4)

    assert reports == []
    assert _files(tmp_path) == {
        live.name: "",
        live.name + ".2": HEADER + "older\n",
        live.name + ".1": HEADER + "old\n",
    }


def test_the_kept_names_stay_on_the_old_files_until_the_new_ones_are_synced(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    live = tmp_path / "kea-leases4.csv"
    live.write_text(HEADER)
    sync = lease_sync.LeaseSync([live])
    sync.tick()
    kept = tmp_path / (live.name + ".kept")
    old = kept.stat().st_ino

    def fail(_fd: int) -> None:
        raise OSError(errno.EIO, "no")

    monkeypatch.setattr(os, "fsync", fail)
    _cleanup(live)
    sync.tick()
    assert kept.stat().st_ino == old


def test_healthy_files_are_not_restored_over(tmp_path: Path) -> None:
    live = _before_the_next_look(tmp_path)
    before = _files(tmp_path)
    assert lease_sync.restore(live) == []
    assert _files(tmp_path) == before


@pytest.mark.parametrize(
    "live_after_cut", ["", HEADER + "new\n"], ids=["lost", "synced"]
)
def test_the_agent_looking_first_leaves_the_kept_copies_alone(
    tmp_path: Path, live_after_cut: str
) -> None:
    """The entrypoint's check and the agent start side by side."""
    live = _before_the_next_look(tmp_path)
    (tmp_path / (live.name + ".2")).write_text("")
    live.write_text(live_after_cut)

    lease_sync.LeaseSync([live]).tick()
    lease_repair.check(live, 4)

    files = _files(tmp_path)
    assert files[live.name + ".2"] == HEADER + "older\n"
    assert files[live.name + ".1"] == HEADER + "old\n"


@pytest.mark.parametrize("name", [".2", ".completed"])
def test_a_result_of_zero_bytes_is_a_lost_one_too(tmp_path: Path, name: str) -> None:
    live = _before_the_next_look(tmp_path)
    result = tmp_path / (live.name + ".2")
    if name != ".2":
        result = result.rename(tmp_path / (live.name + name))
    result.write_bytes(bytes(200_000))
    live.write_text(HEADER)

    lease_sync.LeaseSync([live]).tick()
    reports = lease_repair.check(live, 4)

    assert reports == []
    assert _files(tmp_path) == {
        live.name: HEADER,
        live.name + ".2": HEADER + "older\n",
        live.name + ".1": HEADER + "old\n",
    }


def test_the_agent_looking_during_a_restore_takes_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    live = _before_the_next_look(tmp_path)
    (tmp_path / (live.name + ".2")).write_text("")
    live.write_text(HEADER + "new\n")
    sync = lease_sync.LeaseSync([live])
    sync.tick()
    real = os.replace

    def replace_then_look(src, dst) -> None:
        real(src, dst)
        monkeypatch.setattr(os, "replace", real)
        sync.tick()
        monkeypatch.setattr(os, "replace", replace_then_look)

    monkeypatch.setattr(os, "replace", replace_then_look)
    assert lease_sync.restore(live) == [live.name + ".1", live.name + ".2"]
