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
    return (
        f"10.0.0.{host},aa:bb:cc:dd:ee:{host:02x},,3600,1900000000,1,0,0,h{host},0,,0\n"
    )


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
        # Kea appended row 2 right behind the zeros.
        (lambda r: r(1) + "\0" * 40 + r(2) + r(3), [1, 2, 3]),
        # A torn row, then zeros: the torn part is not kept.
        (lambda r: r(1) + r(4)[:20] + "\0" * 40 + r(2), [1, 2]),
        # Only the end of a row survived behind the zeros.
        (lambda r: r(1) + "\0" * 40 + r(2)[12:] + r(3), [1, 3]),
        # A zero-filled tail, and a line of nothing but zeros.
        (lambda r: r(1) + "\0" * 40 + "\n" + r(2) + "\0" * 4096, [1, 2]),
        # Longer than ``csv.field_size_limit``: the whole read used to raise.
        (lambda r: r(1) + "\0" * 200_000 + r(2), [1, 2]),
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
    live.write_text(("\0" * 8 + _v4(1)) * 3)
    watcher = _watcher(tmp_path)
    with capture_logs() as logs:
        watcher._tail(live, _parse_row, "_pending")
        watcher._tail(live, _parse_row, "_pending")
    seen = [e for e in logs if e["event"] == "lease_file_zero_bytes_skipped"]
    assert [(e["lines"], e["zero_bytes"]) for e in seen] == [(3, 24)]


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
