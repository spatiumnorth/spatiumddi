"""Zero bytes a power cut leaves in Kea's lease file (#6280).

The first row Kea appends after the restart starts on the same line as the
zeros, so they ended up in the address the agent reported, and the control
plane refused the whole batch.
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from structlog.testing import capture_logs

from spatium_dhcp_agent import leases
from spatium_dhcp_agent.leases import LeaseWatcher, _parse_row, _parse_row_v6


def _v4(host: int) -> str:
    return f"10.0.0.{host},aa:bb:cc:dd:ee:{host:02x},,3600,1900000000,1,0,0,h{host},0,,0\n"


def _v6(host: int) -> str:
    return (
        f"2001:db8::{host:x},00:01:00:01:aa:bb:cc:dd,3600,1900000000,1,1800,0,"
        f"{host},128,0,0,h{host},,0,,,,0\n"
    )


def _watcher(tmp_path: Path) -> LeaseWatcher:
    cfg = SimpleNamespace(
        kea_lease_file=tmp_path / "kea-leases4.csv",
        kea_lease_file_v6=tmp_path / "kea-leases6.csv",
        kea_control_socket=tmp_path / "kea4",
        kea_control_socket_v6=tmp_path / "kea6",
    )
    return LeaseWatcher(cfg, ["t"], SimpleNamespace(lease_count_since_start=0))


@pytest.mark.parametrize(
    "row,parse,attr,name,prefix",
    [
        (_v4, _parse_row, "_pending", "kea-leases4.csv", "10.0.0."),
        (_v6, _parse_row_v6, "_pending_v6", "kea-leases6.csv", "2001:db8::"),
    ],
)
@pytest.mark.parametrize(
    "damage,expected",
    [
        # Something behind the zeros on their line: not read from the file.
        (lambda r: r(1) + "\0" * 40 + r(2) + r(3), [1, 3]),
        # A torn row, then zeros.
        (lambda r: r(1) + r(4)[:20] + "\0" * 40 + r(2) + r(3), [1, 3]),
        # Only the end of a row survived behind the zeros.
        (lambda r: r(1) + "\0" * 40 + r(2)[12:] + r(3), [1, 3]),
        # A zero-filled tail, and a line of nothing but zeros.
        (lambda r: r(1) + "\0" * 40 + "\n" + r(2) + "\0" * 4096, [1, 2]),
        # Longer than ``csv.field_size_limit``: the whole read used to raise.
        (lambda r: r(1) + "\0" * 200_000 + r(2) + r(3), [1, 3]),
    ],
    ids=["glued", "torn", "fragment", "tail", "huge"],
)
def test_zero_bytes_cost_only_the_damaged_row(
    tmp_path: Path,
    row: Any,
    parse: Any,
    attr: str,
    name: str,
    prefix: str,
    damage: Any,
    expected: list[int],
) -> None:
    (tmp_path / name).write_text(damage(row))
    watcher = _watcher(tmp_path)
    watcher._tail(tmp_path / name, parse, attr)
    addresses = [event["ip_address"] for event in getattr(watcher, attr)]
    assert addresses == [f"{prefix}{n}" for n in expected]


def test_one_log_line_per_read(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # A fresh proxy: the module's logger may already be cached by another test.
    monkeypatch.setattr(leases, "log", leases.structlog.get_logger("t6280"))
    live = tmp_path / "kea-leases4.csv"
    live.write_text(("\0" * 8 + "\n" + _v4(1)) * 3)
    watcher = _watcher(tmp_path)
    with capture_logs() as logs:
        watcher._tail(live, _parse_row, "_pending")
        watcher._tail(live, _parse_row, "_pending")
    seen = [e for e in logs if e["event"] == "lease_file_zero_bytes_skipped"]
    assert [(e["lines"], e["zero_bytes"]) for e in seen] == [(3, 24)]


def test_the_end_of_a_row_is_not_another_address(tmp_path: Path) -> None:
    # 192.168.1.5 cut to 2.168.1.5 keeps every column.
    row = "192.168.1.5,aa:bb:cc:dd:ee:05,,3600,1900000000,1,0,0,h5,0,,0\n"
    live = tmp_path / "kea-leases4.csv"
    live.write_text("\0" * 4096 + row[2:])
    watcher = _watcher(tmp_path)
    watcher._tail(live, _parse_row, "_pending")
    assert watcher._pending == []


@pytest.mark.parametrize(
    "row,parse,attr,name",
    [
        (_v4(7).replace(",3600,", ",0,"), _parse_row, "_pending", "kea-leases4.csv"),
        (_v6(7).replace(",3600,", ",0,"), _parse_row_v6, "_pending_v6", "kea-leases6.csv"),
    ],
    ids=["v4", "v6"],
)
def test_a_removal_behind_zeros_is_still_reported(
    tmp_path: Path, row: str, parse: Any, attr: str, name: str
) -> None:
    # Kea's table no longer holds a removed lease, so only the file says it.
    (tmp_path / name).write_text("\0" * 40 + row)
    watcher = _watcher(tmp_path)
    watcher._tail(tmp_path / name, parse, attr)
    assert [e["deleted"] for e in getattr(watcher, attr)] == [True]


@pytest.mark.parametrize("family", [4, 6])
def test_a_damaged_file_asks_keas_lease_table_at_once(tmp_path: Path, family: int) -> None:
    name = f"kea-leases{family}.csv"
    live = tmp_path / name
    live.write_text("")
    watcher = _watcher(tmp_path)
    snapshot = watcher.snapshot if family == 4 else watcher.snapshot_v6
    posted: list[dict[str, Any]] = []
    lease = {
        "ip-address": "10.0.0.2" if family == 4 else "2001:db8::2",
        "hw-address": "aa:bb:cc:dd:ee:02",
        "duid": "00:01:00:01:aa:bb:cc:dd",
        "cltt": 1900000000,
        "valid-lft": 3600,
    }
    snapshot._fetch = lambda args: {"result": 0, "arguments": {"leases": [lease]}}
    snapshot._post = lambda payload: posted.append(payload) or 200
    snapshot.step()  # the walk at agent start: the throttle now counts
    posted.clear()

    live.write_text("\0" * 40 + (_v4(2) if family == 4 else _v6(2)))
    watcher._tail(
        live,
        _parse_row if family == 4 else _parse_row_v6,
        "_pending" if family == 4 else "_pending_v6",
    )
    snapshot.step()

    assert [e["ip_address"] for p in posted for e in p["leases"]] == [lease["ip-address"]]


@pytest.mark.parametrize("address", ["garbage", "10.0.0", "2001:db8::1"])
def test_a_v4_row_with_an_unreadable_address_is_dropped(address: str) -> None:
    row = _v4(1).strip().split(",")
    row[0] = address
    assert _parse_row(row) is None


@pytest.mark.parametrize("mac", ["aa:bb", "zz:bb:cc:dd:ee:ff", ":".join(["ab"] * 20)])
def test_a_mac_the_control_plane_cannot_store(mac: str) -> None:
    v4 = _v4(1).strip().split(",")
    v4[1] = mac
    assert _parse_row(v4) is None
    # A v6 lease is keyed on its DUID, so it is kept without the MAC.
    v6 = _v6(1).strip().split(",")
    v6[12] = mac
    event = _parse_row_v6(v6)
    assert event is not None and event["mac_address"] is None
