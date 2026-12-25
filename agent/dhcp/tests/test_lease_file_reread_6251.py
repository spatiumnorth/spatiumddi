"""What the first read of Kea's lease file sends (#6251).

The file is a log: an address a device released and took again is a grant, a
release and a grant. The control plane tells that from the lease's present
state by the release's start, and by the rows of one address arriving
together.
"""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from spatium_dhcp_agent.leases import LeaseWatcher, _parse_row, _parse_row_v6
from spatium_dhcp_agent.spool import SENT

_T = 1_790_000_000
_MAC_A = "aa:bb:cc:dd:ee:01"
_MAC_B = "aa:bb:cc:dd:ee:02"


def _row(ip: str, granted: int, *, mac: str = _MAC_A, lifetime: int = 7200, state: int = 0) -> str:
    """One v4 row: granted at ``_T + granted``; lifetime 0 is a deletion, whose
    ``expire`` is the start of the lease it ended."""
    return f"{ip},{mac},,{lifetime},{_T + granted + lifetime},1,0,0,dev,{state},,0\n"


def _release(ip: str, granted: int, *, mac: str = _MAC_A) -> str:
    return _row(ip, granted, mac=mac, lifetime=0, state=3)


def _start(seconds: int) -> str:
    return datetime.fromtimestamp(_T + seconds, tz=UTC).isoformat()


class _Posts:
    enabled = True

    def __init__(self) -> None:
        self.batches: list[list[dict[str, Any]]] = []
        self.spool = self

    def __len__(self) -> int:
        return 0

    def ship(self, payload: dict[str, Any]) -> str:
        self.batches.append(payload["leases"])
        return SENT


def _read(tmp_path: Path, content: str, parse: Any = _parse_row) -> list[list[dict[str, Any]]]:
    """The batches a started agent posts for a lease file holding ``content``."""
    cfg = SimpleNamespace(
        kea_lease_file=tmp_path / "kea-leases4.csv",
        kea_lease_file_v6=tmp_path / "kea-leases6.csv",
        kea_control_socket=tmp_path / "kea4",
        kea_control_socket_v6=tmp_path / "kea6",
    )
    watcher = LeaseWatcher(cfg, ["t"], SimpleNamespace(lease_count_since_start=0))
    posts = _Posts()
    watcher._shipper = posts  # type: ignore[assignment]
    cfg.kea_lease_file.write_text(content)
    watcher._tail(cfg.kea_lease_file, parse, "_pending")
    watcher._flush()
    assert watcher.pending_status()["pending_events"] == 0
    return posts.batches


def test_a_release_is_sent_with_the_start_of_the_lease_it_ended(tmp_path: Path) -> None:
    (batch,) = _read(tmp_path, _row("10.0.0.5", 0) + _release("10.0.0.5", 0))
    assert [(e["deleted"], e["starts_at"], e["ends_at"]) for e in batch][1] == (
        True,
        _start(0),
        None,
    )


def test_a_v6_release_is_sent_with_its_start() -> None:
    row = ["2001:db8::5", "00:03:00:01:aa", "0", str(_T), "1", "0", "0", "7", "128"]
    event = _parse_row_v6([*row, "0", "0", "dev", "", "3"])
    assert event is not None
    assert (event["deleted"], event["starts_at"], event["ends_at"]) == (True, _start(0), None)


def test_renewals_are_left_out_and_each_end_is_kept(tmp_path: Path) -> None:
    ip = "10.0.0.5"
    content = "".join(
        [
            _row(ip, 0),
            _row(ip, 10),
            _release(ip, 10),
            _row(ip, 20),
            _row(ip, 30),
            _row(ip, 40),
        ]
    )
    (batch,) = _read(tmp_path, content)
    assert [(e["deleted"], e["starts_at"]) for e in batch] == [
        (False, _start(10)),
        (True, _start(10)),
        (False, _start(40)),
    ]


def test_another_client_and_an_earlier_start_are_not_renewals(tmp_path: Path) -> None:
    ip = "10.0.0.5"
    content = _row(ip, 50) + _row(ip, 40) + _row(ip, 60, mac=_MAC_B)
    (batch,) = _read(tmp_path, content)
    assert [e["starts_at"] for e in batch] == [_start(50), _start(40), _start(60)]


def test_addresses_are_sent_in_the_order_of_their_last_row(tmp_path: Path) -> None:
    content = (
        _row("10.0.0.1", 0)
        + _row("10.0.0.2", 1, mac=_MAC_B)
        + _release("10.0.0.1", 0)
        + _row("10.0.0.3", 2)
    )
    (batch,) = _read(tmp_path, content)
    assert [e["ip_address"] for e in batch] == ["10.0.0.2", "10.0.0.1", "10.0.0.1", "10.0.0.3"]


def test_the_rows_of_an_address_are_not_cut_into_two_batches(tmp_path: Path) -> None:
    addresses = [f"10.0.{n // 250}.{n % 250 + 1}" for n in range(250)]
    content = "".join(_row(ip, 0) for ip in addresses)
    content += "".join(_release(ip, 0) + _row(ip, 10) for ip in addresses)
    batches = _read(tmp_path, content)

    assert sum(len(b) for b in batches) == 750
    assert all(len(b) <= 100 for b in batches)
    seen: set[str] = set()
    for batch in batches:
        here = {e["ip_address"] for e in batch}
        assert not here & seen
        seen |= here


def test_an_address_with_more_events_than_a_batch_is_still_sent() -> None:
    from spatium_dhcp_agent.leases import _batch_length

    pending = [{"ip_address": "10.0.0.1"}] * 250
    assert _batch_length(pending) == 100
    assert _batch_length([{"ip_address": "10.0.0.0"}, *pending]) == 1
