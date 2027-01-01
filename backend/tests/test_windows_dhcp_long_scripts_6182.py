"""Many reservations in one call to a Windows DHCP server (#6182).

Before a write, the reservations are read so that they can be put back. With
more than about 75 of them the read was longer than a Windows command line, and
so was putting back ten that have names and descriptions: the bulk delete was
refused, and an undo did not run. Such a script goes over stdin.
"""

from __future__ import annotations

import base64
from types import SimpleNamespace
from typing import Any

import pytest

from app.drivers import _winrm
from app.drivers.dhcp import windows
from app.drivers.dhcp.windows import WindowsDHCPReadOnlyDriver

SCOPE = "10.250.121.0"
SERVER = SimpleNamespace(host="192.0.2.1")


@pytest.fixture
def sent(monkeypatch: pytest.MonkeyPatch) -> list[tuple[str, str]]:
    """``(way, script)`` of every script that reaches the server."""
    out: list[tuple[str, str]] = []

    def _answer(way: str) -> Any:
        def _run(session: Any, script: str) -> Any:
            out.append((way, script))
            body = base64.b64encode(b'{"rows": []}')
            return SimpleNamespace(std_out=body, std_err=b"", status_code=0)

        return _run

    monkeypatch.setattr(_winrm, "_run_non_interactive", _answer("command line"))
    monkeypatch.setattr(_winrm, "_run_ps_over_stdin", _answer("stdin"))
    monkeypatch.setattr(
        _winrm.socket, "create_connection", lambda *a, **k: SimpleNamespace(close=lambda: None)
    )
    monkeypatch.setattr(windows, "_load_credentials", lambda _s: {"username": "u", "password": "p"})
    return out


def _mac(i: int) -> str:
    return f"02:00:00:00:{i >> 8:02x}:{i & 255:02x}"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("count", "ways"),
    [(1, ["command line"]), (100, ["stdin"]), (250, ["stdin", "stdin", "command line"])],
)
async def test_reservations_are_read_however_many(
    sent: list[tuple[str, str]], count: int, ways: list[str]
) -> None:
    state = await WindowsDHCPReadOnlyDriver().read_reservations(
        SERVER, scope_id=SCOPE, mac_addresses=[_mac(i) for i in range(count)]
    )
    assert len(state["ids"]) == count
    assert [way for way, _ in sent] == ways


@pytest.mark.asyncio
async def test_reservations_with_long_texts_are_put_back(sent: list[tuple[str, str]]) -> None:
    ids = [_mac(i).replace(":", "-") for i in range(10)]
    rows = [
        {
            "ip": f"10.250.121.{100 + i}",
            "client_id": cid,
            "name": f"a-longer-host-name-{i}",
            "description": "Reception desk printer, room 204, ground floor",
            "type": "Dhcp",
        }
        for i, cid in enumerate(ids)
    ]
    await WindowsDHCPReadOnlyDriver().restore_reservations(
        SERVER, scope_id=SCOPE, state={"ids": ids, "rows": rows}
    )
    assert [way for way, _ in sent] == ["stdin"]
