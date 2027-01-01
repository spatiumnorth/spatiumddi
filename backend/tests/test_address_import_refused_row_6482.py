"""#6482: an address import row refused for a conflicting DHCP reservation is
not left stored as Static DHCP."""

from __future__ import annotations

from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.audit import AuditLog
from tests.test_windows_reservation_moved_6481 import MAC, _known_row, _row, _setup

FIRST, SECOND = "10.20.0.61", "10.20.0.62"


async def _import(client: AsyncClient, subnet_id: Any, auth: Any, *addresses: str) -> Any:
    csv = "address,status,mac_address\n" + "".join(f"{a},static_dhcp,{MAC}\n" for a in addresses)
    resp = await client.post(
        "/api/v1/ipam/import/addresses/commit",
        data={"subnet_id": str(subnet_id), "strategy": "overwrite"},
        files={"file": ("a.csv", csv, "text/csv")},
        headers=auth,
    )
    assert resp.status_code == 200, resp.text
    return resp.json()


@pytest.mark.asyncio
@pytest.mark.parametrize("before", [None, "static_dhcp", "reserved"])
async def test_the_second_row_for_one_device_is_not_static_dhcp(
    client: AsyncClient,
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    before: str | None,
) -> None:
    _scope, subnet, auth, _server = await _setup(db_session, monkeypatch, held=None)
    if before:
        await _known_row(db_session, subnet.id, address=SECOND, status=before, mac_address=None)

    body = await _import(client, subnet.id, auth, FIRST, SECOND)

    expected = "reserved" if before == "reserved" else "allocated"
    (warning,) = [w for w in body["dhcp_warnings"] if w.startswith(SECOND)]
    assert "no reservation was created" in warning
    assert f"stored as {expected}" in warning
    assert (await _row(db_session, subnet.id, SECOND)).status == expected
    assert (await _row(db_session, subnet.id, FIRST)).status == "static_dhcp"
    # #6696: the audit row carries the status that was stored.
    row = await _row(db_session, subnet.id, SECOND)
    (entry,) = (
        await db_session.execute(
            select(AuditLog).where(
                AuditLog.resource_type == "ip_address", AuditLog.resource_id == str(row.id)
            )
        )
    ).scalars()
    assert entry.new_value["status"] == expected


@pytest.mark.asyncio
async def test_a_failed_push_keeps_a_reserved_row_static_dhcp(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    _scope, subnet, auth, server = await _setup(db_session, monkeypatch, held=None)
    await _import(client, subnet.id, auth, FIRST)

    async def _refuse(*args: Any, **kw: Any) -> bool:
        raise RuntimeError("Windows says no")

    async def _nothing(*args: Any, **kw: Any) -> None:
        return None

    server.apply_reservation = _refuse
    server.restore_reservations = _nothing
    resp = await client.post(
        "/api/v1/ipam/import/addresses/commit",
        data={"subnet_id": str(subnet.id), "strategy": "overwrite"},
        files={"file": ("a.csv", f"address,status,hostname\n{FIRST},static_dhcp,desk\n")},
        headers=auth,
    )

    assert "DHCP reservation sync failed" in resp.json()["errors"][0]
    assert (await _row(db_session, subnet.id, FIRST)).status == "static_dhcp"
