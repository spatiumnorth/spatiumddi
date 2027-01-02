"""Put Kea's lease files on the disk (#6347).

Kea's memfile backend and ``kea-lfc`` write, rename and delete lease files and
never call ``fsync`` (3.2.1: ``persist`` flushes a row to the kernel, no more).
A lease-file cleanup, hourly here, renames the live file to ``.1``, starts a
new one, and ``kea-lfc`` merges ``.2`` + ``.1`` into ``.output``, renames that
to ``.completed``, deletes the old ``.2`` and ``.1`` and renames ``.completed``
to ``.2``. The deletes reach the disk with the filesystem's next journal commit
(5 s on ext4), the new file's content only with writeback (about 30 s), so a
power cut in between left ``.2`` and the live file both empty.

The agent runs as the same user as Kea, and Linux flushes a file's data on
``fsync`` of a read-only descriptor, so this looks at the files often and syncs
them:

* ``.completed``, ``.2`` and ``.1`` as soon as one is new, the cleanup's result
  first: syncing any file commits the journal, the deletes with it;
* the live file as soon as it is new, then at most every
  :data:`LIVE_SYNC_SECONDS` while it grows, which bounds the rows a power cut
  can take;
* the directory when a name got another file.

A sync cannot come before ``kea-lfc``'s deletes, so the live file and ``.2``
also get a second name, ``<file>.kept`` (a hard link: no copy). It moves to a
new file only once that file is on the disk, so the old content stays there
meanwhile. A power cut inside that gap leaves ``.2`` or ``.completed`` empty or
all zeros, which ``kea-lfc`` never writes (it always writes a header), and
:func:`restore` then puts the kept files back before Kea starts. Kea's start
and the agent's run side by side, so no kept name moves onto such a file.

It runs in its own thread, one ``fsync`` at a time, so a disk that hangs holds
up nothing else: not Kea, the lease tailer or the heartbeat.
"""

from __future__ import annotations

import errno
import os
import threading
import time
from collections.abc import Iterable
from pathlib import Path

import structlog

log = structlog.get_logger(__name__)

#: How often the files are looked at (a ``stat`` each). A cleanup's new files
#: are unsynced for at most this long plus the ``fsync`` itself.
POLL_SECONDS = 0.2
#: The least time between two syncs of a live file that only grew, and between
#: two tries after a failed one.
LIVE_SYNC_SECONDS = 5.0


#: The second name of a file whose content is on the disk.
KEPT = ".kept"


def _named(live: Path, suffix: str) -> Path:
    return live.with_name(live.name + suffix)


def _inode(path: Path) -> int | None:
    try:
        return path.stat().st_ino
    except FileNotFoundError:
        return None


def _blank(path: Path) -> bool:
    """A file that is there and holds nothing but zero bytes, or no byte at all:
    what a power cut leaves of a file that never reached the disk. Kea and
    ``kea-lfc`` always write a header, so they never leave one."""
    try:
        with path.open("rb") as fh:
            while chunk := fh.read(65536):
                if chunk.count(0) != len(chunk):
                    return False
    except FileNotFoundError:
        return False
    return True


def restore(live: Path) -> list[str]:
    """Before Kea starts: put the kept files back after a power cut that took a
    cleanup's result. Returns the names restored.

    The caller has checked that no ``kea-lfc`` is running. The kept live file
    comes back as ``.1``, which Kea loads after ``.2``, as it was rotated.
    """
    lost = [p for p in (_named(live, ".completed"), _named(live, ".2")) if _blank(p)]
    if not lost:
        return []
    restored = []
    # ``.1`` first, and each name replaced in one step: the agent starts beside
    # this and moves no kept name while ``.1`` is there or ``.2`` is blank.
    for kept, name in (
        (_named(live, KEPT), _named(live, ".1")),
        (_named(live, ".2" + KEPT), _named(live, ".2")),
    ):
        usable = kept.exists() and not _blank(kept) and _inode(kept) != _inode(live)
        if not usable or (name.exists() and not _blank(name)):
            continue
        tmp = _named(name, ".restore-tmp")
        tmp.unlink(missing_ok=True)
        os.link(kept, tmp)
        os.replace(tmp, name)
        restored.append(name.name)
    if restored:
        # They would hide .2 / .1 (.completed) or say nothing (.2).
        for path in lost:
            if _blank(path):
                path.unlink()
        _fsync(live.parent)
        log.warning(
            "kea_lease_file_restored",
            files=restored,
            detail="a power cut took the last lease-file cleanup's result",
        )
    return restored


def _fsync(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


class LeaseSync:
    def __init__(self, lease_files: Iterable[Path]) -> None:
        #: The live files; one entry when both families share a name.
        self.lease_files = list(dict.fromkeys(lease_files))
        #: path -> (what was synced, or None after a failure; when)
        self._seen: dict[Path, tuple[tuple[int, int, int, int] | None, float]] = {}
        self._failed: set[Path] = set()
        self._unlinkable: set[Path] = set()

    def _sync(self, path: Path) -> bool:
        """``fsync`` one file or directory. A failure is logged once per path,
        until it works again."""
        try:
            _fsync(path)
        except FileNotFoundError:
            return False  # renamed or deleted since the look; seen next time
        except OSError as exc:
            if path not in self._failed:
                self._failed.add(path)
                log.error(
                    "kea_lease_file_sync_failed",
                    file=str(path),
                    error=str(exc),
                    errno=errno.errorcode.get(exc.errno or 0),
                    detail="a power cut can lose leases until this works again",
                )
            return False
        if path in self._failed:
            self._failed.discard(path)
            log.info("kea_lease_file_sync_recovered", file=str(path))
        return True

    def tick(self) -> None:
        """Sync what changed since the last call."""
        directories: dict[Path, None] = {}
        for live in self.lease_files:
            # In this order: see the module docstring.
            for suffix in (".completed", ".2", ".1", ""):
                path = live.with_name(live.name + suffix)
                try:
                    st = path.stat()
                except OSError:
                    self._seen.pop(path, None)
                    continue
                now = time.monotonic()
                state = (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns)
                seen = self._seen.get(path)
                last = seen[0] if seen else None
                if last == state:
                    continue
                new_file = last is None or last[:2] != state[:2]
                # A new file goes at once; a grown live file, and a retry, wait.
                waits = last is None or (not suffix and not new_file)
                if seen and waits and now - seen[1] < LIVE_SYNC_SECONDS:
                    continue
                if not self._sync(path):
                    self._seen[path] = (None, now)
                    continue
                # The state from before the sync: a row appended during it is
                # synced next time.
                self._seen[path] = (state, now)
                if new_file:
                    directories[path.parent] = None
        for directory in directories:
            self._sync(directory)
        for live in self.lease_files:
            self._keep(live)

    def _keep(self, live: Path) -> None:
        """Move the ``.kept`` names to the current files, once a cleanup is over
        and they are on the disk."""
        files = (_named(live, ".2"), live)
        try:
            if any(_inode(_named(live, s)) is not None for s in (".1", ".completed")):
                return
            synced: dict[Path, int] = {}
            for path in files:
                inode = _inode(path)
                if inode is None:
                    continue
                state = self._seen.get(path, (None, 0.0))[0]
                if state is None or state[1] != inode:
                    return  # not on the disk yet: the old names stay
                synced[path] = inode
            stale = {p: i for p, i in synced.items() if _inode(_named(p, KEPT)) != i}
            # A blank file is what a power cut left, and the kept names are what
            # :func:`restore` will read: they stay until it has run.
            if not stale or any(_blank(p) for p in files):
                return
            for path, inode in stale.items():
                kept = _named(path, KEPT)
                tmp = _named(kept, ".tmp")
                tmp.unlink(missing_ok=True)
                os.link(path, tmp)
                if _inode(tmp) != inode:  # renamed by Kea just now
                    tmp.unlink()
                    return
                os.replace(tmp, kept)
        except FileNotFoundError:
            return  # a cleanup started meanwhile; next time
        except OSError as exc:
            if live not in self._unlinkable:
                self._unlinkable.add(live)
                log.error("kea_lease_file_keep_failed", file=str(live), error=str(exc))
            return
        self._sync(live.parent)

    def run(self, stop: threading.Event) -> None:
        while not stop.is_set():
            try:
                self.tick()
            except Exception as exc:  # noqa: BLE001 — never end the thread
                log.error("kea_lease_file_sync_error", error=str(exc))
                stop.wait(LIVE_SYNC_SECONDS)
            stop.wait(POLL_SECONDS)


def start(lease_files: Iterable[Path]) -> threading.Event:
    """Run a :class:`LeaseSync` in a daemon thread; set the result to stop it.

    Not one of the threads whose death restarts the container, and never
    joined: an ``fsync`` stuck on a sick disk must not keep the agent from
    anything else.
    """
    stop = threading.Event()
    sync = LeaseSync(lease_files)
    threading.Thread(
        target=sync.run, args=(stop,), name="lease-sync", daemon=True
    ).start()
    return stop
