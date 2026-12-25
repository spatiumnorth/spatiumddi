"""A lease written after a power cut stands on a line of its own (#6394).

Kea appends behind the last byte of the file. After a power cut that is often a
run of zero bytes (or half a row), and a row sharing their line is discarded at
the next start.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from spatium_dhcp_agent import lease_repair
from spatium_dhcp_agent.lease_repair import check

HEADER = {f: lease_repair._HEADERS[f] + b"\n" for f in (4, 6)}
ROW = {
    4: b"10.9.0.%d,aa:bb:cc:00:00:01,,3600,1900000000,1,0,0,h,0,,0",
    6: b"2001:db8::%d,00:01:00:01:aa:bb:01,3600,1900000000,1,1800,0,1,128,0,0,h,,0,,,,0",
}


@pytest.fixture(params=[4, 6])
def family(request: pytest.FixtureRequest) -> int:
    return request.param


@pytest.fixture
def live(tmp_path: Path, family: int) -> Path:
    return tmp_path / f"kea-leases{family}.csv"


def kea_appends(path: Path, row: bytes) -> None:
    with path.open("ab") as fh:
        fh.write(row + b"\n")


@pytest.mark.parametrize(
    "tail",
    [
        b"\0" * 1981,  # the cut as reported
        b"%half" + b"\0" * 400,  # a row cut short, then zeros
        b"%half",  # a row cut short alone
        b"%whole",  # a whole row that lost only its newline
    ],
)
def test_the_next_row_starts_its_own_line(live: Path, family: int, tail: bytes) -> None:
    whole = ROW[family] % 2
    tail = tail.replace(b"%half", whole[:30]).replace(b"%whole", whole)
    before = HEADER[family] + ROW[family] % 1 + b"\n" + tail
    live.write_bytes(before)
    inode = live.stat().st_ino

    assert check(live, family) == []
    # One newline added, nothing else: no row that was there can be gone.
    assert live.read_bytes() == before + b"\n"
    assert live.stat().st_ino == inode

    kea_appends(live, ROW[family] % 3)
    assert live.read_bytes().split(b"\n")[-2] == ROW[family] % 3


def test_a_header_without_a_newline_gets_one(live: Path, family: int) -> None:
    live.write_bytes(HEADER[family][:-1])
    check(live, family)
    assert live.read_bytes() == HEADER[family]


@pytest.mark.parametrize(
    "content",
    [
        b"%row\n",
        # Zeros further down, with rows behind them: nothing left to do.
        b"%row\n" + b"\0" * 64 + b"%row\n%row\n",
    ],
)
def test_a_file_that_ends_in_a_newline_is_not_written(
    live: Path, family: int, content: bytes
) -> None:
    content = HEADER[family] + content.replace(b"%row", ROW[family] % 1)
    live.write_bytes(content)
    live.chmod(0o440)  # opening it for writing would fail for a non-root user
    before = live.stat()
    assert check(live, family) == []
    assert live.read_bytes() == content
    assert live.stat().st_mtime_ns == before.st_mtime_ns


def test_a_file_of_zeros_is_rewritten_and_ends_in_a_newline(
    live: Path, family: int
) -> None:
    live.write_bytes(b"\0" * 4096)
    [report] = check(live, family)
    assert report["problem"] == "bad_header"
    assert live.read_bytes() == HEADER[family]


@pytest.mark.parametrize("sibling", ["1", "2", "completed", "output"])
def test_only_the_live_file_is_appended_to(
    live: Path, family: int, sibling: str
) -> None:
    other = live.with_name(f"{live.name}.{sibling}")
    content = HEADER[family] + ROW[family] % 1 + b"\n" + b"\0" * 32
    other.write_bytes(content)
    live.write_bytes(HEADER[family])
    check(live, family)
    assert other.read_bytes() == content


def test_the_live_file_is_ended_while_a_cleanup_runs(
    live: Path, family: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    # kea-lfc can outlive the daemon; it works on .1 / .2, never the live file.
    monkeypatch.setattr(lease_repair, "lfc_running", lambda _path: True)
    live.write_bytes(HEADER[family] + b"\0" * 32)
    check(live, family)
    assert live.read_bytes().endswith(b"\0\n")


def test_a_huge_file_is_not_read_to_find_its_end(live: Path, family: int) -> None:
    with live.open("wb") as fh:
        fh.write(HEADER[family])
        fh.truncate(8 << 30)  # sparse: 8 GiB that reading would take long over
    check(live, family)
    assert live.stat().st_size == (8 << 30) + 1


def test_a_file_that_cannot_be_written_does_not_stop_the_check(
    live: Path, family: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    content = HEADER[family] + b"\0" * 32
    live.write_bytes(content)
    real_open = Path.open

    def refuse(self: Path, mode: str = "r", *args, **kwargs):
        if mode == "ab":
            raise PermissionError(13, "not yours", str(self))
        return real_open(self, mode, *args, **kwargs)

    monkeypatch.setattr(Path, "open", refuse)
    assert check(live, family) == []
    assert live.read_bytes() == content
