"""Make Kea's lease files loadable before it starts (#6295).

Kea refuses to start when the first line of a lease file it reads is not a
header it knows, and nothing recovers by itself: the container restarts for
ever and no device gets an address. A power cut can leave exactly that (the
file's new length reaches the disk, its data does not), and Kea rewrites the
whole file in every lease-file cleanup.

The entrypoint runs this module before EVERY start of a daemon::

    python3 -m spatium_dhcp_agent.lease_repair --family 4 /var/lib/kea/kea-leases4.csv

At start Kea 3.2.1 reads ``<file>.completed`` if it exists, else ``<file>.2``
then ``<file>.1``, and then ``<file>`` (``Memfile_LeaseMgr::loadLeasesFromFiles``);
a bad header in any of them stops it. ``<file>.output`` is not read. It also
reads ``<file>.pid``, the lease-file cleanup's pid file, and refuses to start
when that holds no number or the number of some other live process.

The rules:

* A file whose header Kea accepts is not rewritten, whatever version of Kea
  wrote it (:func:`header_accepted` is Kea's own test). The one thing written
  to it: a live file that does not end in a newline gets one (#6394). Kea
  appends its next row straight after the last byte, so behind the zeros or
  the cut row a power cut left, that row shared their line and was discarded
  at the following start.
* Otherwise the original is kept as ``<file>.damaged-<time>`` (a name Kea and
  the lease tailer never read, at most :data:`KEEP_COPIES` of them) and a new
  file with the full header and every whole row takes its place, atomically.
* As in #6280, no lease is taken from a line that holds zero bytes. A removal
  (``valid_lifetime`` 0) behind zeros is kept: dropping it would let an older
  row in ``.2`` bring the removed lease back, and a removal with a wrong
  address matches no lease. Any other address dropped here keeps whatever an
  older file (``.2`` / ``.1``) holds for it, which Kea loads first.
* When a power cut took a cleanup's result, the copies the agent keeps under ``.kept``
  come back first (:func:`.lease_sync.restore`, #6347).
* Anything that goes wrong leaves the files as they were.

What was done is logged as JSON and left in ``<state dir>/lease_repairs/`` for
the agent's heartbeat to report once.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import socket
import sys
import time
import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

import structlog

from . import lease_sync
from .log import configure_logging

log = structlog.get_logger(__name__)

# kea-leases{4,6}.csv columns, in Kea's order (csv_lease_file{4,6}.cc). Kea only
# ever appends columns, and accepts a header that stops after ``hostname``.
_HEADERS = {
    4: (
        b"address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,"
        b"fqdn_rev,hostname,state,user_context,pool_id"
    ),
    6: (
        b"address,duid,valid_lifetime,expire,subnet_id,pref_lifetime,lease_type,"
        b"iaid,prefix_len,fqdn_fwd,fqdn_rev,hostname,hwaddr,state,user_context,"
        b"hwtype,hwaddr_source,pool_id"
    ),
}
COLUMNS = {family: header.split(b",") for family, header in _HEADERS.items()}
MIN_COLUMNS = {family: cols.index(b"hostname") + 1 for family, cols in COLUMNS.items()}
# What a row written before a column existed gets for it, as Kea upgrades it.
_DEFAULTS = {b"state": b"0", b"pool_id": b"0"}
_LIFETIME_COLUMN = {4: 3, 6: 2}

#: Damaged originals kept per lease file.
KEEP_COPIES = 3
#: Reports waiting for the control plane.
KEEP_REPORTS = 20
REPORT_DIR = "lease_repairs"
# A lease row is a few hundred bytes (user_context included). Longer is junk,
# and is read in pieces so a file with no newline cannot fill memory.
_MAX_LINE = 1 << 20
_BOM = b"\xef\xbb\xbf"

_HEX = rb"[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2})*"
_UINT = rb"\d{1,10}"
_FLAG = rb"[01]"
_TEXT = rb"[^,\x00-\x1f\x7f]*"
_OPTIONAL_HEX = rb"(?:" + _HEX + rb")?"
_FIELDS = {
    4: [
        _TEXT,  # address, checked with inet_pton
        _OPTIONAL_HEX,  # hwaddr
        _OPTIONAL_HEX,  # client_id
        _UINT,  # valid_lifetime
        _UINT,  # expire
        _UINT,  # subnet_id
        _FLAG,
        _FLAG,
        _TEXT,  # hostname
        _UINT,  # state
        _TEXT,  # user_context (commas are escaped by Kea)
        _UINT,  # pool_id
    ],
    6: [
        _TEXT,  # address
        _HEX,  # duid
        _UINT,  # valid_lifetime
        _UINT,  # expire
        _UINT,  # subnet_id
        _UINT,  # pref_lifetime
        _UINT,  # lease_type
        _UINT,  # iaid
        _UINT,  # prefix_len
        _FLAG,
        _FLAG,
        _TEXT,  # hostname
        _OPTIONAL_HEX,  # hwaddr
        _UINT,  # state
        _TEXT,  # user_context
        rb"\d{0,10}",  # hwtype
        rb"\d{0,10}",  # hwaddr_source
        _UINT,  # pool_id
    ],
}


def _row_pattern(family: int) -> re.Pattern[bytes]:
    """A whole row of any schema version: the columns up to ``hostname`` are
    required, each later one optional in order."""
    fields = _FIELDS[family]
    required = MIN_COLUMNS[family]
    tail = b""
    for field in reversed(fields[required:]):
        tail = rb"(?:," + field + tail + rb")?"
    return re.compile(b",".join(fields[:required]) + tail)


_ROW = {family: _row_pattern(family) for family in (4, 6)}


def header_accepted(line: bytes, family: int) -> bool:
    """Kea's ``VersionedCSVFile::validateHeader`` on the first non-empty line
    (without its newline): each column matches by position, and there are at
    least as many as up to ``hostname``. Extra columns are ignored."""
    values = line.split(b",")
    columns = COLUMNS[family]
    shared = min(len(values), len(columns))
    return shared >= MIN_COLUMNS[family] and values[:shared] == columns[:shared]


def _whole_row(line: bytes, family: int) -> list[bytes] | None:
    """The row's values padded to the current schema, or None."""
    if not _ROW[family].fullmatch(line):
        return None
    values = line.split(b",")
    address = values[0].decode("ascii", errors="replace")
    try:
        socket.inet_pton(socket.AF_INET if family == 4 else socket.AF_INET6, address)
    except (OSError, ValueError):
        return None
    for column in COLUMNS[family][len(values) :]:
        values.append(_DEFAULTS.get(column, b""))
    return values


def _first_line(path: Path) -> bytes:
    """The first non-empty line, as ``CSVFile::next`` reads it."""
    with path.open("rb") as fh:
        while True:
            line = fh.readline(_MAX_LINE)
            if line != b"\n":
                return line[:-1] if line.endswith(b"\n") else line


def _lines(fh: BinaryIO) -> Iterator[tuple[bytes, bool, int]]:
    """``(line without newline, ends in newline, zero bytes)``; an over-long
    line comes out as its last piece, marked as not whole."""
    overlong = False
    zeros = 0
    while True:
        line = fh.readline(_MAX_LINE)
        if not line:
            if zeros or overlong:
                # An over-long last line that ended exactly on a piece.
                yield b"\0" if zeros else b"?", False, zeros
            return
        zeros += line.count(0)
        ended = line.endswith(b"\n")
        if not ended and len(line) >= _MAX_LINE:
            overlong = True
            continue
        body = line[:-1] if ended else line
        if overlong:
            # Behind zeros the tail can still be a removal row; anything else
            # that was part of an over-long line is junk.
            body = body if b"\0" in body else b"\0" + body
            overlong = False
        yield body, ended, zeros
        zeros = 0


@dataclass
class Salvage:
    rows_kept: int = 0
    rows_dropped: int = 0
    zero_bytes: int = 0


def salvage(source: BinaryIO, target: BinaryIO, family: int) -> Salvage:
    """Write the full header and every whole row of ``source`` to ``target``."""
    result = Salvage()
    lifetime = _LIFETIME_COLUMN[family]
    target.write(_HEADERS[family] + b"\n")
    for line, ended, zeros in _lines(source):
        result.zero_bytes += zeros
        damaged = b"\0" in line
        if damaged:
            line = line.rpartition(b"\0")[2]
        line = line.removeprefix(_BOM).removesuffix(b"\r")
        if not line or header_accepted(line, family):
            continue
        # A last line with no newline may be cut short.
        values = _whole_row(line, family) if ended else None
        if values is None and line.startswith(b"address"):
            continue  # what is left of a header
        if values is None or (damaged and values[lifetime] != b"0"):
            result.rows_dropped += 1
            continue
        target.write(b",".join(values) + b"\n")
        result.rows_kept += 1
    return result


def _fsync_dir(directory: Path) -> None:
    fd = os.open(directory, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _copy_name(path: Path) -> Path:
    """A new name that sorts after every earlier one, to the nanosecond."""
    now = time.time_ns()
    stamp = time.strftime("%Y%m%dT%H%M%S", time.gmtime(now // 1_000_000_000))
    return path.with_name(f"{path.name}.damaged-{stamp}.{now % 1_000_000_000:09d}Z")


def _prune_copies(path: Path) -> None:
    copies = sorted(path.parent.glob(f"{path.name}.damaged-*"))
    for old in copies[:-KEEP_COPIES]:
        try:
            old.unlink()
        except OSError as exc:
            log.warning(
                "kea_lease_file_copy_prune_failed", file=str(old), error=str(exc)
            )


def _set_aside(path: Path) -> Path:
    copy = _copy_name(path)
    os.replace(path, copy)
    _fsync_dir(path.parent)
    _prune_copies(path)
    return copy


def _replace(path: Path, family: int) -> tuple[Path, Salvage]:
    """Rewrite ``path`` from its whole rows, keeping the original."""
    tmp = path.with_name(f".{path.name}.repair-tmp")
    before = path.stat()
    copy = _copy_name(path)
    try:
        tmp.unlink(missing_ok=True)
        with path.open("rb") as source, tmp.open("wb") as target:
            result = salvage(source, target, family)
            target.flush()
            try:
                os.fchown(target.fileno(), before.st_uid, before.st_gid)
            except PermissionError:
                pass  # not root: the file is ours, which Kea can open too
            os.fchmod(target.fileno(), before.st_mode & 0o7777)
            os.fsync(target.fileno())
        try:
            os.link(path, copy)
        except OSError:
            # No hard links here, or not onto a file another user owns.
            shutil.copy2(path, copy)
        os.replace(tmp, path)
    except OSError:
        # Nothing was replaced: leave no half-made file or copy behind.
        tmp.unlink(missing_ok=True)
        if path.exists() and path.stat().st_ino == before.st_ino:
            copy.unlink(missing_ok=True)
        raise
    _fsync_dir(path.parent)
    _prune_copies(path)
    return copy, result


def _size(path: Path) -> int | None:
    try:
        return path.stat().st_size
    except FileNotFoundError:
        return None


def _sibling(path: Path, suffix: str) -> Path:
    return path.with_name(f"{path.name}.{suffix}")


def _loadable(path: Path, family: int) -> bool:
    """Has content and a header Kea accepts."""
    return bool(_size(path)) and header_accepted(_first_line(path), family)


def _end_last_line(path: Path) -> None:
    """Give a last line without a newline its newline (#6394), so the row Kea
    writes next starts a line of its own.

    No byte already there changes and Kea reads the same rows as before, so no
    copy is kept. Only the last byte is read.
    """
    with path.open("rb") as fh:
        fh.seek(-1, os.SEEK_END)
        if fh.read(1) == b"\n":
            return
    with path.open("ab") as fh:
        fh.write(b"\n")
        fh.flush()
        os.fsync(fh.fileno())
    log.warning(
        "kea_lease_file_line_ended",
        file=path.name,
        detail="the lease file did not end in a newline; Kea's next lease "
        "would have been discarded at its following start",
    )


def lfc_running(path: Path, proc_root: Path = Path("/proc")) -> bool:
    """Whether a ``kea-lfc`` is working on ``path``'s files. It can outlive the
    daemon that started it, and its files must not be touched meanwhile."""
    previous = os.fsencode(_sibling(path, "2"))
    for entry in proc_root.glob("[0-9]*"):
        try:
            argv = (entry / "cmdline").read_bytes().split(b"\0")
        except OSError:
            continue
        if os.path.basename(argv[0]) == b"kea-lfc" and previous in argv:
            return True
    return False


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except (OSError, OverflowError):
        return False
    return True


def _clear_stale_pid_file(path: Path) -> None:
    """Remove the cleanup's pid file when Kea would refuse to start over it and
    no cleanup is running (the caller checked)."""
    pid_file = _sibling(path, "pid")
    try:
        with pid_file.open("rb") as fh:
            text = fh.read(64)
    except FileNotFoundError:
        return
    # Kea reads ``fs >> pid`` and requires the stream to still be good after
    # it, so the number must be followed by something.
    match = re.match(rb"\s*\+?(\d+)\s", text)
    pid = int(match.group(1)) if match else 0
    if match and not (pid and _alive(pid)):
        return
    pid_file.unlink()
    log.warning(
        "kea_lfc_pid_file_removed",
        file=str(pid_file),
        reason="no lease-file cleanup is running and Kea would not start over this file",
    )


def write_report(state_dir: Path, report: dict[str, object]) -> None:
    """Queue one report for the heartbeat. Best effort."""
    try:
        directory = state_dir / REPORT_DIR
        directory.mkdir(parents=True, exist_ok=True)
        name = f"{time.time_ns():020d}-{report['id']}.json"
        tmp = directory / f".{name}.tmp"
        tmp.write_text(json.dumps(report))
        tmp.replace(directory / name)
        for old in sorted(directory.glob("*.json"))[:-KEEP_REPORTS]:
            old.unlink(missing_ok=True)
    except OSError as exc:
        log.warning("kea_lease_repair_report_write_failed", error=str(exc))


def _report(
    path: Path,
    family: int,
    problem: str,
    copy: Path | None = None,
    result: Salvage | None = None,
) -> dict[str, object]:
    return {
        "id": uuid.uuid4().hex,
        "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "family": family,
        "file": path.name,
        "problem": problem,
        "rows_kept": result.rows_kept if result else 0,
        "rows_dropped": result.rows_dropped if result else 0,
        "zero_bytes": result.zero_bytes if result else 0,
        "kept_as": copy.name if copy else None,
    }


def _check_file(path: Path, live: Path, family: int) -> dict[str, object] | None:
    """Make one lease file loadable. Returns a report when something was wrong."""
    size = _size(path)
    if size is None:
        return None
    completed = _sibling(live, "completed")
    previous, rotated = _sibling(live, "2"), _sibling(live, "1")
    sources = [_size(previous), _size(rotated)]
    if size == 0:
        # Kea writes a header into an empty file and reads no lease from it.
        if path == completed and any(sources):
            # ... and with this one present it ignores .2 and .1.
            return _report(path, family, "empty", _set_aside(path))
        if path == live and not (sources[1] or _size(completed)):
            # Kea never leaves its own file empty: the content is gone. Write
            # the header Kea would, so this is said once.
            with path.open("wb") as fh:
                fh.write(_HEADERS[family] + b"\n")
                fh.flush()
                os.fsync(fh.fileno())
            return _report(path, family, "empty")
        return None
    if header_accepted(_first_line(path), family):
        return None
    if path == completed and _loadable(previous, family) and _loadable(rotated, family):
        # .2 and .1 hold everything it was made from.
        return _report(path, family, "bad_header", _set_aside(path))
    copy, result = _replace(path, family)
    if path == completed and not result.rows_kept and any(sources):
        # An empty .completed would hide .2 / .1.
        path.unlink()
        _fsync_dir(path.parent)
    return _report(path, family, "bad_header", copy, result)


def check(
    live: Path, family: int, state_dir: Path | None = None
) -> list[dict[str, object]]:
    """Check every file Kea reads for ``live`` and repair what would stop it."""
    reports: list[dict[str, object]] = []
    if lfc_running(live):
        files = [live]  # the others are the running cleanup's
    else:
        try:
            _clear_stale_pid_file(live)
        except OSError as exc:
            log.error("kea_lfc_pid_file_check_failed", file=str(live), error=str(exc))
        try:
            lease_sync.restore(live)  # #6347
        except OSError as exc:
            log.error("kea_lease_file_restore_failed", file=str(live), error=str(exc))
        # The live file last: what it decides about an empty file depends on
        # the others as they are after their own repair.
        files = [_sibling(live, s) for s in ("completed", "2", "1")] + [live]
    for path in files:
        try:
            report = _check_file(path, live, family)
        except Exception as exc:  # noqa: BLE001 — never worse than not looking
            # Kea will say what it thinks of the file; nothing was changed.
            log.error("kea_lease_file_repair_failed", file=str(path), error=str(exc))
            continue
        if report is None:
            continue
        reports.append(report)
        fields = {k: v for k, v in report.items() if k not in ("id", "at")}
        if report["problem"] == "empty":
            log.error(
                "kea_lease_file_empty",
                detail="the lease file had no content; Kea does not know the leases it held",
                **fields,
            )
        else:
            log.error(
                "kea_lease_file_repaired",
                detail="Kea would not have started: the file did not begin with a lease header",
                **fields,
            )
        if state_dir is not None:
            write_report(state_dir, report)
    # Only the live file: Kea appends to no other. A running cleanup does not
    # touch it, and one that Kea would not load is left as it is.
    try:
        if _loadable(live, family):
            _end_last_line(live)
    except OSError as exc:
        log.error("kea_lease_file_line_end_failed", file=str(live), error=str(exc))
    return reports


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--family", type=int, choices=(4, 6), required=True)
    parser.add_argument("lease_file", type=Path)
    args = parser.parse_args(argv)
    configure_logging(os.environ.get("LOG_LEVEL", "INFO"))
    state_dir = Path(os.environ.get("CACHE_DIR", "/var/lib/spatium-dhcp-agent"))
    check(args.lease_file, args.family, state_dir)
    return 0


if __name__ == "__main__":
    sys.exit(main())
