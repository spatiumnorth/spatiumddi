"""#6482: saving one address as Static DHCP whose reservation is refused for a
conflict does not leave it stored as Static DHCP (create, next free, edit, bulk
edit), keeping what was typed. Also #6481 with two Windows servers."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.audit import AuditLog
from app.models.dhcp import DHCPScope, DHCPServer, DHCPStaticAssignment
from app.services.dhcp import windows_writethrough as wt
from tests.test_windows_reservation_moved_6481 import (
    CLIENT_ID,
    MAC,
    NEW,
    OLD,
    _known_row,
    _row,
    _setup,
    _Windows,
)

HELD, TARGET = "10.20.0.50", "10.20.0.62"


async def _conflicting(
    client: AsyncClient, db: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> tuple[Any, Any]:
    """A subnet whose scope already reserves ``MAC`` at ``HELD``."""
    scope, subnet, auth, _server = await _setup(db, monkeypatch, held=None)
    made = await client.post(
        f"/api/v1/dhcp/scopes/{scope.id}/statics",
        json={"ip_address": HELD, "mac_address": MAC},
        headers=auth,
    )
    assert made.status_code == 201, made.text
    return subnet, auth


async def _audited_status(db: AsyncSession, row_id: Any, action: str) -> str:
    entry = (
        (
            await db.execute(
                select(AuditLog)
                .where(AuditLog.resource_id == str(row_id), AuditLog.action == action)
                .order_by(AuditLog.seq.desc())
            )
        )
        .scalars()
        .first()
    )
    assert entry is not None and entry.new_value is not None
    return entry.new_value["status"]


@pytest.mark.asyncio
@pytest.mark.parametrize("route", ["addresses", "next"])
async def test_a_refused_create_is_stored_as_allocated(
    client: AsyncClient,
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    route: str,
) -> None:
    subnet, auth = await _conflicting(client, db_session, monkeypatch)
    body = {
        "status": "static_dhcp",
        "mac_address": MAC,
        "hostname": "desk",
        "description": "by the door",
        "force": True,
    }
    if route == "addresses":
        body["address"] = TARGET

    resp = await client.post(f"/api/v1/ipam/subnets/{subnet.id}/{route}", json=body, headers=auth)

    assert resp.status_code == 201, resp.text
    out = resp.json()
    assert "no reservation was created" in out["dhcp_static_warning"] or "already reserved" in (
        out["dhcp_static_warning"]
    )
    assert "stored as allocated" in out["dhcp_static_warning"]
    assert out["dhcp_static_changed"] is False
    assert (out["status"], out["hostname"], out["mac_address"], out["description"]) == (
        "allocated",
        "desk",
        MAC,
        "by the door",
    )
    assert await _audited_status(db_session, out["id"], "create") == "allocated"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("before", "stored", "unasked"),
    [
        ("allocated", "allocated", False),
        ("reserved", "reserved", False),
        ("available", "allocated", False),
        ("static_dhcp", "allocated", True),
    ],
)
async def test_a_refused_edit_goes_back_to_what_it_was(
    client: AsyncClient,
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    before: str,
    stored: str,
    unasked: bool,
) -> None:
    subnet, auth = await _conflicting(client, db_session, monkeypatch)
    until = datetime.now(UTC).replace(microsecond=0) + timedelta(days=3)
    await _known_row(
        db_session,
        subnet.id,
        address=TARGET,
        status=before,
        mac_address=None,
        reserved_until=until if before == "reserved" else None,
    )
    row_id = (await _row(db_session, subnet.id, TARGET)).id

    resp = await client.put(
        f"/api/v1/ipam/addresses/{row_id}",
        json={"status": "static_dhcp", "mac_address": MAC, "hostname": "desk", "force": True},
        headers=auth,
    )

    assert resp.status_code == 200, resp.text
    out = resp.json()
    assert f"stored as {stored}" in out["dhcp_static_warning"]
    assert out["dhcp_static_changed"] is unasked
    row = await _row(db_session, subnet.id, TARGET)
    assert (row.status, row.hostname, str(row.mac_address)) == (stored, "desk", MAC)
    assert row.reserved_until == (until if before == "reserved" else None)


@pytest.mark.asyncio
async def test_a_refused_bulk_edit_says_so(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    subnet, auth = await _conflicting(client, db_session, monkeypatch)
    await _known_row(db_session, subnet.id, address=TARGET, status="reserved")
    row_id = (await _row(db_session, subnet.id, TARGET)).id

    resp = await client.post(
        "/api/v1/ipam/addresses/bulk-edit",
        json={"ip_ids": [str(row_id)], "changes": {"status": "static_dhcp"}},
        headers=auth,
    )

    assert resp.status_code == 200, resp.text
    (warning,) = resp.json()["warnings"]
    assert warning.startswith(f"{TARGET}: ") and "stored as reserved" in warning
    assert (await _row(db_session, subnet.id, TARGET)).status == "reserved"
    # The status did not change, so the audit row does not list it (#883).
    entry = (
        await db_session.execute(
            select(AuditLog).where(AuditLog.resource_id == str(row_id), AuditLog.action == "update")
        )
    ).scalar_one()
    assert "status" not in (entry.changed_fields or [])
    assert "static_dhcp" not in str(entry.new_value)


@pytest.mark.asyncio
async def test_a_reservation_at_the_address_keeps_it_static_dhcp(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    subnet, auth = await _conflicting(client, db_session, monkeypatch)
    row = await _row(db_session, subnet.id, HELD)
    # Unlinked, and another device's MAC typed on the reserved address.
    row.static_assignment_id = None
    reservation = (await db_session.execute(select(DHCPStaticAssignment))).scalars().one()
    reservation.ip_address_id = None
    await db_session.commit()

    resp = await client.put(
        f"/api/v1/ipam/addresses/{row.id}",
        json={"mac_address": "02:00:00:00:00:99", "force": True},
        headers=auth,
    )

    assert resp.status_code == 200, resp.text
    assert (await _row(db_session, subnet.id, HELD)).status == "static_dhcp"


@pytest.mark.asyncio
async def test_two_windows_servers_report_the_moved_reservation_once(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    scope, subnet, auth, _server = await _setup(db_session, monkeypatch, held=None)
    group = (await db_session.get(DHCPScope, scope.id)).group_id
    partner = DHCPServer(
        name="partner", driver="windows_dhcp", host="127.0.0.2", port=67, server_group_id=group
    )
    db_session.add(partner)
    await db_session.commit()
    # Only the partner holds the old reservation.
    boxes = {"partner": _Windows({CLIENT_ID: OLD}), "first": _Windows()}

    class _Pair:
        def __getattr__(self, name: str) -> Any:
            async def _call(server: Any, **kw: Any) -> Any:
                box = boxes["partner" if server.name == "partner" else "first"]
                return await getattr(box, name)(server, **kw)

            return _call

    monkeypatch.setattr(wt, "get_driver", lambda _name: _Pair())

    resp = await client.post(
        f"/api/v1/dhcp/scopes/{scope.id}/statics",
        json={"ip_address": NEW, "mac_address": MAC},
        headers=auth,
    )

    assert resp.status_code == 201, resp.text
    (warning,) = [w for w in resp.json()["warnings"] if "it was removed" in w]
    assert OLD in warning
    assert [b.res for b in boxes.values()] == [{CLIENT_ID: NEW}, {CLIENT_ID: NEW}]
