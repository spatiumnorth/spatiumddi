"""Text 1.1.1 stored as question marks is not written over Windows' own (#7413).

Letters the server's console code page lacks were read as "?". A "?" can also
be meant, so it is what Windows holds that tells the two apart, unless the
request has just typed the text.
"""

from __future__ import annotations

import base64
import json
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.drivers.dhcp import windows
from app.services.dhcp import windows_writethrough as wt
from tests.test_dhcp_windows_failover_manage import _auth, _token
from tests.test_dhcp_windows_scope_sync import _fixture
from tests.test_windows_dhcp_damaged_text_6168 import (
    MAC,
    SERVER,
    _Driver,
    _line,
    _stored,
)

GOOD = "Кабинет 5"
BAD = "??????? 5"


def _emit(state: dict[str, Any]) -> str:
    return base64.b64encode(json.dumps(state).encode()).decode()


class _Windows:
    def __init__(self) -> None:
        self.text = GOOD
        self.writes: list[str] = []

    def __call__(self, server: Any, creds: Any, script: str, **_kw: Any) -> str:
        if "$o.name = [string]$s.Name" in script:
            return _emit({"present": True, "name": self.text, "description": self.text})
        if "$rows += " in script:
            return _emit({"rows": [{"description": self.text, "client_id": "x"}]})
        self.writes.append(script)
        return "OK"


@pytest.fixture
def win(monkeypatch: pytest.MonkeyPatch) -> _Windows:
    fake = _Windows()
    monkeypatch.setattr(windows, "_run_ps", fake)
    monkeypatch.setattr(windows, "_load_credentials", lambda server: {})
    return fake


@pytest.mark.parametrize(
    ("stored", "held", "lost"),
    [
        (BAD, GOOD, True),
        ("printer room?", "printer room?", False),
        ("printer room?", "printer room.", False),
        ("Room ??", "Room 𠮷", True),
        ("??? 5", GOOD, False),
        ("??????? 6", GOOD, False),
    ],
)
def test_what_counts_as_lost_letters(stored: str, held: str, lost: bool) -> None:
    assert windows.lost_letters(stored, held) is lost


async def _scope(text: str, **kw: Any) -> None:
    await windows.WindowsDHCPReadOnlyDriver().apply_scope(
        SERVER,
        scope_id="10.20.0.0",
        subnet_mask="255.255.0.0",
        start_range="10.20.0.10",
        end_range="10.20.0.99",
        name=text,
        description=text,
        lease_seconds=3600,
        is_active=True,
        options={},
        **kw,
    )


async def test_a_scope_save_leaves_the_right_text(win: _Windows) -> None:
    await _scope(BAD)
    update = _line(win.writes[0], "Set-DhcpServerv4Scope")
    assert "-Name" not in update and "-Description" not in update


@pytest.mark.parametrize(
    ("text", "kw"),
    [("printer room?", {}), (BAD, {"typed": ("name", "description")})],
)
async def test_a_meant_or_typed_question_mark_is_written(
    win: _Windows, text: str, kw: dict[str, Any]
) -> None:
    await _scope(text, **kw)
    update = _line(win.writes[0], "Set-DhcpServerv4Scope")
    assert "-Name $name" in update and "-Description $desc" in update


async def test_a_reservation_save_leaves_the_right_description(win: _Windows) -> None:
    driver = windows.WindowsDHCPReadOnlyDriver()
    args: dict[str, Any] = {
        "scope_id": "10.20.0.0",
        "ip_address": "10.20.0.5",
        "mac_address": MAC,
        "hostname": "desk",
        "description": BAD,
    }
    await driver.apply_reservation(SERVER, **args)
    await driver.apply_reservation(SERVER, **args, typed=("description",))
    old, typed = (_line(s, "Set-DhcpServerv4Reservation") for s in win.writes)
    assert "-Description" not in old and "-Description $desc" in typed


@pytest.mark.parametrize(
    ("body", "written"),
    [
        ({"lease_time": 7200}, False),
        # The form sends the stored text back with every save.
        ({"name": BAD, "description": BAD, "lease_time": 7200}, False),
        ({"name": "Lab ?", "description": "Lab ?"}, True),
    ],
)
async def test_a_scope_edit_writes_only_text_somebody_typed(
    client: AsyncClient,
    db_session: AsyncSession,
    win: _Windows,
    body: dict[str, Any],
    written: bool,
) -> None:
    _srv, scope, _subnet = await _fixture(db_session)
    scope.name = scope.description = BAD
    await db_session.commit()
    response = await client.put(
        f"/api/v1/dhcp/scopes/{scope.id}", json=body, headers=_auth(await _token(db_session))
    )
    assert response.status_code == 200, response.text
    # The line that also sets the range: others only switch the scope off and on.
    (update,) = (
        line
        for line in win.writes[-1].splitlines()
        if "Set-DhcpServerv4Scope" in line and line.endswith("`")
    )
    assert ("-Name $name" in update) is written
    assert ("-Description $desc" in update) is written


@pytest.mark.parametrize(("changed", "sent"), [(False, GOOD), (True, BAD)])
async def test_a_moved_reservation_keeps_the_description_windows_had(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, changed: bool, sent: str
) -> None:
    st = await _stored(db_session)
    st.description = BAD
    drv = _Driver()

    async def held(server: Any, **kw: Any) -> Any:
        return {"rows": [{"ip": "10.20.0.9", "name": "desk", "description": GOOD}]}

    monkeypatch.setattr(drv, "read_reservations", held)
    monkeypatch.setattr(wt, "get_driver", lambda _name: drv)
    await wt.push_static_change(
        db_session, st, action="update", prev_ip="10.20.0.9", description_changed=changed
    )
    (call,) = drv.calls
    assert call["description"] == sent
