"""Text an earlier version stored damaged is never written to Windows DHCP.

1.1.1 read non-ASCII text as U+FFFD (#6168). A save before a sync wrote it
over the right text on Windows, and a reservation's host name, cleaned when it
was stored (``r-ception``), renamed the reservation on any later save.
"""

from __future__ import annotations

import base64
import json
import re
from types import SimpleNamespace
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.drivers.dhcp import windows
from app.drivers.dhcp.base import MACBlockDef, ReservationItem
from app.models.dhcp import DHCPStaticAssignment
from app.services.dhcp import windows_writethrough as wt
from app.services.dhcp.pull_leases import _apply_wire_fields
from tests.test_dhcp_windows_failover_manage import _auth, _token
from tests.test_dhcp_windows_scope_sync import _fixture

MAC = "02:00:00:00:61:68"
BAD = "hf-\ufffdtage caf\ufffd"
GOOD = "hf-étage café"
SERVER = SimpleNamespace(id="s1", name="w1", host="dhcp1", credentials_encrypted=b"x")


@pytest.fixture
def scripts(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    seen: list[str] = []

    def run(server: Any, creds: Any, script: str, **_kw: Any) -> str:
        seen.append(script)
        blob = re.search(r"FromBase64String\('([^']+)'\)", script)
        if blob and "scopeId" in base64.b64decode(blob.group(1)).decode():
            ops = json.loads(base64.b64decode(blob.group(1)))
            rows = ops if isinstance(ops, list) else ops.get("ops", [])
            return json.dumps([{"change_index": i, "ok": True} for i in range(len(rows))])
        return "OK"

    monkeypatch.setattr(windows, "_run_ps", run)
    monkeypatch.setattr(windows, "_load_credentials", lambda server: {})
    return seen


async def _scope(text: str, *, create: bool = True) -> None:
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
        create_if_missing=create,
    )


def _line(script: str, cmdlet: str) -> str:
    return next(line for line in script.replace("`\n", " ").splitlines() if f"{cmdlet} " in line)


async def test_a_scope_update_leaves_windows_text_alone(scripts: list[str]) -> None:
    await _scope(BAD)
    (script,) = scripts
    assert "\ufffd" not in script
    update = _line(script, "Set-DhcpServerv4Scope")
    assert "-Name" not in update and "-Description" not in update
    assert "-LeaseDuration" in update


async def test_accented_scope_text_is_still_written(scripts: list[str]) -> None:
    await _scope(GOOD)
    (script,) = scripts
    update = _line(script, "Set-DhcpServerv4Scope")
    assert "-Name $name" in update and "-Description $desc" in update
    assert GOOD in script


async def _reserve(hostname: str, description: str, **kw: Any) -> None:
    await windows.WindowsDHCPReadOnlyDriver().apply_reservation(
        SERVER,
        scope_id="10.20.0.0",
        ip_address="10.20.0.5",
        mac_address=MAC,
        hostname=hostname,
        description=description,
        **kw,
    )


async def test_a_reservation_update_leaves_damaged_and_unchanged_text(
    scripts: list[str],
) -> None:
    await _reserve("desk", BAD)
    await _reserve("r-ception", GOOD, keep_name=True)
    damaged, unchanged = scripts
    assert "\ufffd" not in damaged
    update = _line(damaged, "Set-DhcpServerv4Reservation")
    assert "-Name $name" in update and "-Description" not in update
    update = _line(unchanged, "Set-DhcpServerv4Reservation")
    assert "-Name" not in update and "-Description $desc" in update


async def test_a_reservation_with_nothing_to_change_is_not_set(scripts: list[str]) -> None:
    """Windows refuses a Set- without a name or description: "Please specify at
    least one of the optional parameters". A tags-only save failed on it."""
    await _reserve("r-ception", BAD, keep_name=True)
    (script,) = scripts
    assert "Set-DhcpServerv4Reservation " not in script
    # One held at another address is still moved, with the text it had.
    assert "Add-DhcpServerv4Reservation" in script
    assert "$desc = [string]$existing.Description" in script
    assert "if ($set.Count) { Set-DhcpServerv4Reservation" in windows._PS_BODY_APPLY_RESERVATION


async def test_accented_reservation_text_is_still_written(scripts: list[str]) -> None:
    await _reserve("desk", GOOD)
    update = _line(scripts[0], "Set-DhcpServerv4Reservation")
    assert "-Name $name" in update and "-Description $desc" in update
    assert GOOD in scripts[0]


async def test_the_batch_write_carries_no_unreadable_text(scripts: list[str]) -> None:
    item = ReservationItem("10.20.0.0", "10.20.0.5", MAC, "desk", BAD)
    data = windows._data_apply_reservation(item)
    assert data["desc"] == "hf-tage caf" and data["skip"] == ["Description"]
    assert "skip" not in windows._data_apply_reservation(
        ReservationItem("10.20.0.0", "10.20.0.5", MAC, "desk", GOOD)
    )


def test_a_mac_block_description_is_written_without_the_unreadable_characters() -> None:
    block = MACBlockDef(mac_address=MAC, reason="other", description=BAD)
    assert "\ufffd" not in windows._deny_description(block)


def test_a_sync_repairs_the_description() -> None:
    st = DHCPStaticAssignment(hostname="r-ception", description=BAD)
    _apply_wire_fields(st, {"hostname": "réception", "description": GOOD})
    # The host name column holds the cleaned form, so the name stays as it is.
    assert (st.hostname, st.description) == ("r-ception", GOOD)


class _Driver:
    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    async def read_reservations(self, server: Any, **kw: Any) -> Any:
        row = {"ip": "10.20.0.9", "name": "réception", "description": GOOD}
        return {"ids": [], "rows": [row]}

    async def restore_reservations(self, server: Any, **kw: Any) -> None: ...

    async def remove_reservation(self, server: Any, **kw: Any) -> None: ...

    async def apply_reservation(self, server: Any, **kw: Any) -> bool:
        self.calls.append(kw)
        return True


async def _stored(db: AsyncSession) -> DHCPStaticAssignment:
    _srv, scope, _subnet = await _fixture(db)
    st = DHCPStaticAssignment(
        scope_id=scope.id,
        ip_address="10.20.0.10",
        mac_address=MAC,
        hostname="r-ception",
        description=BAD,
    )
    db.add(st)
    await db.commit()
    return st


@pytest.mark.parametrize(
    ("body", "keeps"),
    [({"description": "new"}, True), ({"tags": {"a": "b"}}, True), ({"hostname": "desk"}, False)],
)
async def test_the_name_is_sent_only_when_the_edit_changes_it(
    client: AsyncClient,
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    body: dict[str, Any],
    keeps: bool,
) -> None:
    st = await _stored(db_session)
    token = await _token(db_session)
    drv = _Driver()
    monkeypatch.setattr(wt, "get_driver", lambda _name: drv)
    response = await client.put(f"/api/v1/dhcp/statics/{st.id}", json=body, headers=_auth(token))
    assert response.status_code == 200, response.text
    (call,) = drv.calls
    assert call.get("keep_name", False) is keeps


async def test_a_moved_reservation_keeps_the_text_windows_had(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    st = await _stored(db_session)
    drv = _Driver()
    monkeypatch.setattr(wt, "get_driver", lambda _name: drv)
    await wt.push_static_change(
        db_session, st, action="update", prev_ip="10.20.0.9", hostname_changed=False
    )
    (call,) = drv.calls
    assert (call["hostname"], call["description"]) == ("réception", GOOD)
