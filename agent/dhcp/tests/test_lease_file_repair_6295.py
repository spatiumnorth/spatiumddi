"""A lease file Kea cannot open is repaired before Kea starts (#6295).

Which shapes stop Kea was measured on the 3.2.1 image: a first line that is not
a header (zero bytes, a cut header, a row, CRLF, a BOM, newlines only) in
``<file>``, ``.completed``, ``.2`` or ``.1``, and a ``.pid`` without a number.
Kea starts with an empty file, leading blank lines, an older or a longer
header, and junk rows.
"""

from __future__ import annotations

import io
import json
import os
import random
from pathlib import Path

import pytest

from spatium_dhcp_agent import lease_repair
from spatium_dhcp_agent.lease_repair import check, header_accepted, salvage

H4 = (
    b"address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,"
    b"hostname,state,user_context,pool_id"
)
H6 = (
    b"address,duid,valid_lifetime,expire,subnet_id,pref_lifetime,lease_type,iaid,"
    b"prefix_len,fqdn_fwd,fqdn_rev,hostname,hwaddr,state,user_context,hwtype,"
    b"hwaddr_source,pool_id"
)


def row(n: int, lifetime: int = 3600) -> bytes:
    return b"10.9.0.%d,aa:bb:cc:00:00:%02x,,%d,1900000000,1,0,0,h%d,0,,0" % (
        n,
        n,
        lifetime,
        n,
    )


def row6(n: int) -> bytes:
    return (
        b"2001:db8::%x,00:01:00:01:aa:bb:%02x,3600,1900000000,1,1800,0,%d,128,0,0,h%d,,0,,,,0"
        % (n, n, n, n)
    )


def lines(*parts: bytes) -> bytes:
    return b"".join(p + b"\n" for p in parts)


@pytest.fixture
def live(tmp_path: Path) -> Path:
    directory = tmp_path / "kea"
    directory.mkdir()
    return directory / "kea-leases4.csv"


def copies(path: Path) -> list[Path]:
    return sorted(path.parent.glob(f"{path.name}.damaged-*"))


@pytest.mark.parametrize(
    "header",
    [
        H4,
        H4[: H4.index(b",state")],  # written before 2.0: stops at hostname
        H4[: H4.index(b",pool_id")],
        H4 + b",a_newer_column",
        H4 + b",",
    ],
)
def test_a_file_kea_accepts_is_never_touched(live: Path, header: bytes) -> None:
    # Junk rows and zeros further down are Kea's to skip, not a reason to write.
    content = b"\n\n" + lines(header, row(1)) + b"\0" * 64 + b"junk\n"
    live.write_bytes(content)
    before = live.stat()
    assert check(live, 4) == []
    assert live.read_bytes() == content
    assert (live.stat().st_ino, live.stat().st_mtime_ns) == (
        before.st_ino,
        before.st_mtime_ns,
    )
    assert os.listdir(live.parent) == [live.name]


@pytest.mark.parametrize(
    "header",
    [H4 + b"\r", b"\xef\xbb\xbf" + H4, H4[:30], H4[: H4.index(b",hostname")], b""],
)
def test_headers_kea_refuses(header: bytes) -> None:
    assert not header_accepted(header, 4)


@pytest.mark.parametrize(
    ("content", "kept", "dropped"),
    [
        pytest.param(b"\0" * 5000, [], 0, id="all-zeros"),
        pytest.param(
            b"\0" * 4096 + lines(H4, row(1), row(2)), [1, 2], 0, id="zeros-first"
        ),
        pytest.param(H4[:30], [], 0, id="header-cut"),
        pytest.param(H4[:30] + b"\n" + lines(row(1)), [1], 0, id="header-cut-rows"),
        pytest.param(lines(row(1), row(2)), [1, 2], 0, id="header-missing"),
        pytest.param(
            # Fixed bytes: a first byte of zero is another case (zeros-first).
            b"\x9f"
            + random.Random(6295).randbytes(3000).replace(b"\n", b"x")
            + b"\n"
            + lines(row(2)),
            [2],
            1,
            id="junk",
        ),
        pytest.param(b"\n\n", [], 0, id="newlines"),
        pytest.param(lines(H4, row(1)).replace(b"\n", b"\r\n"), [1], 0, id="crlf"),
        pytest.param(b"\xef\xbb\xbf" + lines(H4, row(1)), [1], 0, id="bom"),
        # A last row with no newline may be cut short.
        pytest.param(b"x\n" + row(1) + b"\n" + row(2), [1], 2, id="no-final-newline"),
        # #6280: no lease from a line holding zero bytes.
        pytest.param(
            b"x\n" + b"\0" * 9 + row(1) + b"\n" + lines(row(2)),
            [2],
            2,
            id="row-behind-zeros",
        ),
    ],
)
def test_damaged_shapes(
    live: Path, content: bytes, kept: list[int], dropped: int
) -> None:
    live.write_bytes(content)
    os.chmod(live, 0o640)
    [report] = check(live, 4)

    assert live.read_bytes() == lines(H4, *[row(n) for n in kept])
    assert live.stat().st_mode & 0o777 == 0o640
    [copy] = copies(live)
    assert copy.read_bytes() == content
    assert (report["problem"], report["rows_kept"], report["rows_dropped"]) == (
        "bad_header",
        len(kept),
        dropped,
    )
    assert report["kept_as"] == copy.name
    assert report["zero_bytes"] == content.count(0)
    # Repaired once: the next start finds a healthy file.
    assert check(live, 4) == []


def test_a_removal_behind_zeros_is_kept(live: Path) -> None:
    """Dropping it would let the older row in .2 bring the lease back."""
    previous = live.with_name(live.name + ".2")
    previous.write_bytes(lines(H4, row(1)))
    live.write_bytes(b"\0" * 100 + row(1, lifetime=0) + b"\n")
    check(live, 4)
    assert live.read_bytes() == lines(H4, row(1, lifetime=0))
    assert previous.read_bytes() == lines(H4, row(1))


def test_an_older_row_is_upgraded(live: Path) -> None:
    short = row(1)[: row(1).index(b",h1") + 3]
    live.write_bytes(b"\0\n" + lines(short))
    check(live, 4)
    assert live.read_bytes() == lines(H4, short + b",0,,0")


def test_a_damaged_v6_file_keeps_its_rows_and_leaves_v4_alone(tmp_path: Path) -> None:
    v4 = tmp_path / "kea-leases4.csv"
    v6 = tmp_path / "kea-leases6.csv"
    v4.write_bytes(lines(H4, row(1)))
    v6.write_bytes(b"\0" * 10 + lines(H6, row6(1)))
    [report] = check(v6, 6)
    assert report["family"] == 6 and report["rows_kept"] == 1
    assert v6.read_bytes() == lines(H6, row6(1))
    assert v4.read_bytes() == lines(H4, row(1))


@pytest.mark.parametrize("suffix", ["2", "1", "completed"])
def test_the_files_kea_reads_beside_it(live: Path, suffix: str) -> None:
    live.write_bytes(lines(H4, row(1)))
    other = live.with_name(f"{live.name}.{suffix}")
    other.write_bytes(b"\0" * 10 + b"\n" + lines(row(2)))
    [report] = check(live, 4)
    assert report["file"] == other.name
    assert other.read_bytes() == lines(H4, row(2))
    assert live.read_bytes() == lines(H4, row(1))


def test_output_is_not_read_by_kea_so_it_is_left(live: Path) -> None:
    output = live.with_name(live.name + ".output")
    output.write_bytes(b"\0" * 10)
    assert check(live, 4) == []
    assert output.read_bytes() == b"\0" * 10


def test_a_damaged_completed_file_gives_way_to_its_sources(live: Path) -> None:
    live.write_bytes(lines(H4))
    for suffix in ("2", "1"):
        live.with_name(f"{live.name}.{suffix}").write_bytes(lines(H4, row(int(suffix))))
    completed = live.with_name(live.name + ".completed")
    completed.write_bytes(b"\0" * 100)
    [report] = check(live, 4)
    assert not completed.exists()
    assert (live.parent / str(report["kept_as"])).read_bytes() == b"\0" * 100


@pytest.mark.parametrize("content", [b"", b"\0" * 100])
def test_a_completed_file_with_no_rows_never_hides_the_previous_one(
    live: Path, content: bytes
) -> None:
    """Kea ignores .2 and .1 while .completed exists."""
    live.write_bytes(lines(H4))
    live.with_name(live.name + ".2").write_bytes(lines(H4, row(1)))
    completed = live.with_name(live.name + ".completed")
    completed.write_bytes(content)
    assert check(live, 4)
    assert not completed.exists()


def test_an_empty_live_file_is_said_once(live: Path) -> None:
    live.write_bytes(b"")
    [report] = check(live, 4)
    assert report["problem"] == "empty"
    assert check(live, 4) == []


def test_an_empty_live_file_beside_the_rotated_one_is_an_interrupted_cleanup(
    live: Path,
) -> None:
    live.write_bytes(b"")
    live.with_name(live.name + ".1").write_bytes(lines(H4, row(1)))
    assert check(live, 4) == []


def test_no_file_at_all_is_a_fresh_install(live: Path) -> None:
    assert check(live, 4) == []
    assert os.listdir(live.parent) == []


@pytest.mark.parametrize(
    ("content", "removed"),
    [
        (b"", True),
        (b"\0\0\0", True),
        (b"junk\n", True),
        (b"1234", True),  # no newline: Kea's read leaves the stream not good
        (b"999999999\n", False),  # no such process: Kea starts
    ],
)
def test_a_pid_file_kea_would_refuse(live: Path, content: bytes, removed: bool) -> None:
    pid_file = live.with_name(live.name + ".pid")
    pid_file.write_bytes(content)
    check(live, 4)
    assert pid_file.exists() is not removed


def test_a_running_cleanup_keeps_its_files(
    live: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(lease_repair, "lfc_running", lambda _live: True)
    pid_file = live.with_name(live.name + ".pid")
    pid_file.write_bytes(b"")
    previous = live.with_name(live.name + ".2")
    previous.write_bytes(b"\0" * 10)
    live.write_bytes(b"\0" * 10)
    [report] = check(live, 4)
    assert report["file"] == live.name
    assert pid_file.exists() and previous.read_bytes() == b"\0" * 10


def test_lfc_running_reads_the_command_line(tmp_path: Path) -> None:
    live = tmp_path / "kea-leases4.csv"
    proc = tmp_path / "proc"
    (proc / "7").mkdir(parents=True)
    cmdline = proc / "7" / "cmdline"
    cmdline.write_bytes(b"/usr/sbin/kea-lfc\0-4\0-x\0%s.2\0" % os.fsencode(live))
    assert lease_repair.lfc_running(live, proc)
    assert not lease_repair.lfc_running(tmp_path / "kea-leases6.csv", proc)


def test_copies_are_bounded(live: Path) -> None:
    for n in range(6):
        live.write_bytes(b"\0" * (10 + n))
        check(live, 4)
    assert [c.stat().st_size for c in copies(live)] == [13, 14, 15]


def test_a_failed_repair_changes_nothing(
    live: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    content = b"\0" * 10 + b"\n" + lines(row(1))
    live.write_bytes(content)

    def full(*_args: object) -> None:
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(lease_repair.os, "fsync", full)
    assert check(live, 4) == []
    assert live.read_bytes() == content
    assert os.listdir(live.parent) == [live.name]


def test_no_hard_links_still_keeps_the_original(
    live: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    content = b"\0" * 10
    live.write_bytes(content)

    def refuse(*_args: object) -> None:
        raise PermissionError(1, "Operation not permitted")

    monkeypatch.setattr(lease_repair.os, "link", refuse)
    check(live, 4)
    assert copies(live)[0].read_bytes() == content
    assert live.read_bytes() == lines(H4)


def test_the_report_is_queued_for_the_heartbeat(live: Path, tmp_path: Path) -> None:
    state = tmp_path / "state"
    live.write_bytes(b"\0" * 10)
    check(live, 4, state)
    [queued] = (state / lease_repair.REPORT_DIR).glob("*.json")
    assert json.loads(queued.read_text())["file"] == live.name


def test_an_endless_line_is_read_in_pieces(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(lease_repair, "_MAX_LINE", 256)

    class Counting(io.BytesIO):
        largest = 0

        def readline(self, limit: int | None = -1) -> bytes:  # type: ignore[override]
            piece = super().readline(limit)
            self.largest = max(self.largest, len(piece))
            return piece

    source = Counting(b"z" * 100_000 + b"\n" + lines(row(1)))
    target = io.BytesIO()
    result = salvage(source, target, 4)
    assert source.largest <= 256
    assert (result.rows_kept, result.rows_dropped) == (1, 1)
    assert target.getvalue() == lines(H4, row(1))


@pytest.mark.parametrize("size", [1024, 1000])
def test_zero_bytes_are_counted_across_pieces(
    monkeypatch: pytest.MonkeyPatch, size: int
) -> None:
    monkeypatch.setattr(lease_repair, "_MAX_LINE", 256)
    result = salvage(io.BytesIO(b"\0" * size), io.BytesIO(), 4)
    assert (result.zero_bytes, result.rows_kept, result.rows_dropped) == (size, 0, 0)
