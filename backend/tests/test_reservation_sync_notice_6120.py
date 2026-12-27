"""#6120: a save that settles an out-of-step address / reservation pair says so.

Saving either side keeps the two in step. When they were already out of step,
even a description-only save removed the reservation or put the old values back
on the address, and answered a plain success.
"""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.audit import AuditLog
from app.models.auth import User
from app.models.dhcp import DHCPServerGroup, DHCPStaticAssignment
from app.models.ipam import IPAddress
from app.services.ai.operations import CreateDHCPStaticArgs, _apply_create_dhcp_static
from app.services.ipam_io.importer import commit_address_import
from app.services.ipam_io.parser import ParsedPayload
from tests.test_address_edit_trashed_reservation_5651 import _setup_trashed
from tests.test_dhcp_static_readdress_live_lease import (
    MAC,
    NEW,
    OLD,
    _reservation,
    _row,
    _scope,
    _superadmin_token,
)
from tests.test_ipam_static_dhcp_1628 import _IPAM_WRITE, _user_with_perms
from tests.test_portal_dhcp_static_ipam_mirror_2901 import IP, _estate
from tests.test_self_service_requests import (
    MODULE,
    REQUESTER_PERMS,
    _auth,
    _enable_module,
    _user,
)

OTHER_MAC = "aa:bb:cc:dd:ee:99"


async def _pair(db: AsyncSession, **edit: Any) -> dict[str, Any]:
    """A reservation and its address, with ``edit`` written to the address only."""
    grp = DHCPServerGroup(name=f"g-{uuid.uuid4().hex[:6]}")
    db.add(grp)
    await db.flush()
    subnet, scope = await _scope(db, grp)
    st = await _reservation(db, scope)
    row = await _row(db, subnet, OLD)
    assert row is not None
    for k, v in edit.items():
        setattr(row, k, v)
    h = {"Authorization": f"Bearer {await _superadmin_token(db)}"}
    ids = {"h": h, "subnet": subnet.id, "scope": scope.id, "row": row.id, "st": st.id}
    await db.commit()
    return ids


async def _audits(db: AsyncSession, resource_type: str, resource_id: object) -> list[AuditLog]:
    res = await db.execute(
        select(AuditLog).where(
            AuditLog.resource_type == resource_type, AuditLog.resource_id == str(resource_id)
        )
    )
    return list(res.scalars().all())


async def _put_address(
    client: AsyncClient, p: dict[str, Any], body: dict[str, Any], h: dict[str, str] | None = None
) -> dict[str, Any]:
    r = await client.put(f"/api/v1/ipam/addresses/{p['row']}", headers=h or p["h"], json=body)
    assert r.status_code == 200, r.text
    return dict(r.json())


async def _put_static(
    client: AsyncClient, p: dict[str, Any], body: dict[str, Any], h: dict[str, str] | None = None
) -> dict[str, Any]:
    r = await client.put(f"/api/v1/dhcp/statics/{p['st']}", headers=h or p["h"], json=body)
    assert r.status_code == 200, r.text
    return dict(r.json())


# ── Saving the address ────────────────────────────────────────────────────────


async def test_description_save_that_removes_the_reservation_says_so(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    p = await _pair(db_session, status="allocated")

    body = await _put_address(client, p, {"description": "moved to the new rack"})

    note = body["dhcp_static_warning"] or ""
    assert "was removed" in note and MAC in note and "printer-7" in note, note
    assert "'allocated'" in note
    assert body["dhcp_static_changed"] is True
    (audit,) = [
        a
        for a in await _audits(db_session, "dhcp_static_assignment", p["st"])
        if a.action == "delete"
    ]
    assert audit.old_value is not None and audit.old_value["mac_address"] == MAC


async def test_description_save_that_changes_the_reservation_says_so(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    p = await _pair(db_session, mac_address=OTHER_MAC, hostname="printer-8")

    body = await _put_address(client, p, {"description": "moved"})

    note = body["dhcp_static_warning"] or ""
    assert f"MAC from '{MAC}' to '{OTHER_MAC}'" in note, note
    assert "host name from 'printer-7' to 'printer-8'" in note
    assert "description" not in note  # the caller asked for that one
    assert body["dhcp_static_changed"] is True
    assert await _audits(db_session, "dhcp_static_assignment", p["st"])


@pytest.mark.parametrize(
    "body",
    [
        {"description": "moved"},
        {"hostname": "printer-9"},
        {"mac_address": OTHER_MAC},
        {"status": "allocated"},
    ],
)
async def test_an_in_step_address_save_says_nothing(
    client: AsyncClient, db_session: AsyncSession, body: dict[str, str]
) -> None:
    p = await _pair(db_session)

    answer = await _put_address(client, p, body)

    assert answer["dhcp_static_warning"] is None
    assert answer["dhcp_static_changed"] is False


async def test_reservation_values_are_hidden_from_who_may_not_read_them(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    p = await _pair(db_session, status="allocated")
    _, editor = await _user_with_perms(
        db_session, [*_IPAM_WRITE, {"action": "delete", "resource_type": "dhcp_static"}]
    )
    await db_session.commit()

    note = (await _put_address(client, p, {"description": "x"}, editor))["dhcp_static_warning"]

    assert note and "was removed" in note, note
    assert MAC not in note and "printer-7" not in note, note


async def test_bulk_edit_returns_what_it_changed(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    p = await _pair(db_session, status="allocated")

    r = await client.post(
        "/api/v1/ipam/addresses/bulk-edit",
        headers=p["h"],
        json={"ip_ids": [str(p["row"])], "changes": {"description": "bulk"}},
    )

    assert r.status_code == 200, r.text
    (note,) = r.json()["warnings"]
    assert "was removed" in note and OLD in note, note


async def test_bulk_edit_of_an_in_step_address_returns_nothing(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    p = await _pair(db_session)

    r = await client.post(
        "/api/v1/ipam/addresses/bulk-edit",
        headers=p["h"],
        json={"ip_ids": [str(p["row"])], "changes": {"description": "bulk"}},
    )

    assert r.status_code == 200, r.text
    assert r.json()["warnings"] == []


async def test_edit_with_the_reservation_in_the_trash_says_so(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    admin, _subnet_id, _scope_id, row_id = await _setup_trashed(client, db_session)
    row = await db_session.get(IPAddress, row_id)
    assert row is not None
    row.hostname = "printer-8"
    await db_session.commit()

    r = await client.put(
        f"/api/v1/ipam/addresses/{row_id}", headers=admin, json={"description": "x"}
    )

    assert r.status_code == 200, r.text
    note = r.json()["dhcp_static_warning"] or ""
    assert "in the Trash" in note and "from 'printer-7' to 'printer-8'" in note, note


# ── Saving the reservation ────────────────────────────────────────────────────


async def test_reservation_description_save_that_undoes_an_edit_says_so(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    p = await _pair(db_session, status="allocated", mac_address=OTHER_MAC, hostname="printer-8")

    body = await _put_static(client, p, {"description": "checked by hand"})

    (note,) = body["warnings"]
    assert "status from 'allocated' to 'static_dhcp'" in note, note
    assert f"MAC from '{OTHER_MAC}' to '{MAC}'" in note
    assert "host name from 'printer-8' to 'printer-7'" in note
    updates = [a for a in await _audits(db_session, "ip_address", p["row"]) if a.action == "update"]
    assert any(a.old_value and a.old_value["mac_address"] == OTHER_MAC for a in updates)


@pytest.mark.parametrize(
    "body", [{"description": "d"}, {"hostname": "printer-9"}, {"mac_address": OTHER_MAC}]
)
async def test_an_in_step_reservation_save_says_nothing(
    client: AsyncClient, db_session: AsyncSession, body: dict[str, str]
) -> None:
    p = await _pair(db_session)

    assert (await _put_static(client, p, body))["warnings"] == []


async def test_a_value_the_caller_set_is_not_reported(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    p = await _pair(db_session, hostname="printer-8", mac_address=OTHER_MAC)

    (note,) = (await _put_static(client, p, {"hostname": "printer-9"}))["warnings"]

    assert "MAC from" in note and "host name" not in note, note


async def test_moving_a_reservation_reports_what_it_overwrote(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    p = await _pair(db_session)
    db_session.add(
        IPAddress(subnet_id=p["subnet"], address=NEW, status="allocated", hostname="laptop")
    )
    await db_session.commit()

    # #6488: another host's address is asked about first.
    body = {"ip_address": NEW, "force": True}
    (note,) = (await _put_static(client, p, body))["warnings"]

    assert f"IPAM address {NEW} was changed" in note, note
    assert "host name from 'laptop' to 'printer-7'" in note


async def test_moving_a_reservation_to_a_free_address_says_nothing(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    p = await _pair(db_session)

    assert (await _put_static(client, p, {"ip_address": NEW}))["warnings"] == []


async def test_address_values_are_hidden_from_who_may_not_read_them(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    p = await _pair(db_session, hostname="secret-name")
    _, dhcp = await _user_with_perms(
        db_session, [{"action": "admin", "resource_type": "dhcp_static"}]
    )
    await db_session.commit()

    (note,) = (await _put_static(client, p, {"description": "d"}, dhcp))["warnings"]

    assert "host name" in note and "secret-name" not in note, note


async def _address_taken(db: AsyncSession, **values: Any) -> tuple[Any, Any, dict[str, str]]:
    grp = DHCPServerGroup(name=f"g-{uuid.uuid4().hex[:6]}")
    db.add(grp)
    await db.flush()
    subnet, scope = await _scope(db, grp)
    db.add(IPAddress(subnet_id=subnet.id, address=OLD, **values))
    h = {"Authorization": f"Bearer {await _superadmin_token(db)}"}
    ids = (subnet.id, scope.id)
    await db.commit()
    return ids[0], ids[1], h


@pytest.mark.parametrize("given", ["", "printer-7"])
async def test_new_reservation_over_a_named_address(
    client: AsyncClient, db_session: AsyncSession, given: str
) -> None:
    _subnet_id, scope_id, h = await _address_taken(db_session, status="allocated", hostname="nas")

    r = await client.post(
        f"/api/v1/dhcp/scopes/{scope_id}/statics",
        headers=h,
        # "nas" is another host's name, so the reservation is confirmed (#6488).
        json={"ip_address": OLD, "mac_address": MAC, "hostname": given, "force": True},
    )

    assert r.status_code == 201, r.text
    if given:
        assert r.json()["warnings"] == []
    else:
        (note,) = r.json()["warnings"]
        assert "host name from 'nas' to (none)" in note, note


async def test_copilot_apply_reports_what_it_overwrote(db_session: AsyncSession) -> None:
    _subnet_id, scope_id, _h = await _address_taken(db_session, status="allocated", hostname="nas")
    admin = (
        (await db_session.execute(select(User).where(User.is_superadmin.is_(True))))
        .scalars()
        .first()
    )
    assert admin is not None

    result = await _apply_create_dhcp_static(
        db_session,
        admin,
        CreateDHCPStaticArgs(scope_id=str(scope_id), ip_address=OLD, mac_address=MAC),
    )

    (note,) = result["warnings"]
    assert "host name from 'nas' to (none)" in note, note


# ── Restoring a scope ─────────────────────────────────────────────────────────


async def test_restore_reports_an_address_it_overwrites(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    p = await _pair(db_session)
    r = await client.delete(f"/api/v1/dhcp/scopes/{p['scope']}", headers=p["h"])
    assert r.status_code == 204, r.text
    db_session.expire_all()
    db_session.add(
        IPAddress(subnet_id=p["subnet"], address=OLD, status="allocated", hostname="laptop")
    )
    await db_session.commit()

    r = await client.post(f"/api/v1/admin/trash/dhcp_scope/{p['scope']}/restore", headers=p["h"])

    assert r.status_code == 200, r.text
    assert any("host name from 'laptop' to 'printer-7'" in w for w in r.json()["warnings"])


async def test_restore_with_nothing_in_the_way_says_nothing(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    p = await _pair(db_session)
    r = await client.delete(f"/api/v1/dhcp/scopes/{p['scope']}", headers=p["h"])
    assert r.status_code == 204, r.text

    r = await client.post(f"/api/v1/admin/trash/dhcp_scope/{p['scope']}/restore", headers=p["h"])

    assert r.status_code == 200, r.text
    assert r.json()["warnings"] == []
    db_session.expire_all()
    st = (await db_session.execute(select(DHCPStaticAssignment))).scalars().one()
    assert st.deleted_at is None


# ── The other writers of an address ──────────────────────────────────────────


async def test_address_import_reports_what_it_changed(db_session: AsyncSession) -> None:
    p = await _pair(db_session, status="allocated")
    admin = (
        (await db_session.execute(select(User).where(User.is_superadmin.is_(True))))
        .scalars()
        .first()
    )
    assert admin is not None

    result = await commit_address_import(
        db_session,
        ParsedPayload(addresses=[{"address": OLD, "description": "from a file"}]),
        current_user=admin,
        subnet_id=p["subnet"],
        strategy="overwrite",
    )

    (note,) = result.dhcp_warnings
    assert "was removed" in note and MAC in note, note


async def test_adopting_a_reservation_says_what_it_did(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """An address and an unlinked reservation of the same MAC: the save links them,
    and the reservation's host name replaces the address's."""
    grp = DHCPServerGroup(name=f"g-{uuid.uuid4().hex[:6]}")
    db_session.add(grp)
    await db_session.flush()
    subnet, scope = await _scope(db_session, grp)
    db_session.add(
        DHCPStaticAssignment(
            scope_id=scope.id, ip_address=OLD, mac_address=MAC, hostname="printer-7"
        )
    )
    row = IPAddress(
        subnet_id=subnet.id, address=OLD, status="static_dhcp", mac_address=MAC, hostname="nas"
    )
    db_session.add(row)
    await db_session.flush()
    p = {"row": row.id, "h": {"Authorization": f"Bearer {await _superadmin_token(db_session)}"}}
    await db_session.commit()

    note = (await _put_address(client, p, {"description": "x"}))["dhcp_static_warning"] or ""

    assert "linked to this address" in note, note
    assert "host name from 'nas' to 'printer-7'" in note


async def test_the_requester_of_a_reservation_reads_no_address_values(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """The approver may read the address; the requester, who reads the result, may not."""
    await _enable_module(db_session, MODULE)
    scope, subnet, _ = await _estate(db_session)
    db_session.add(
        IPAddress(subnet_id=subnet.id, address=IP, status="allocated", hostname="payroll-db")
    )
    _, requester = await _user(db_session, name="req", permissions=REQUESTER_PERMS)
    _, approver = await _user(
        db_session,
        name="appr",
        permissions=[
            {"action": "approve", "resource_type": "change_request"},
            {"action": "read", "resource_type": "change_request"},
            {"action": "admin", "resource_type": "dhcp_static"},
            {"action": "read", "resource_type": "subnet"},
        ],
    )
    await db_session.commit()
    r = await client.post(
        "/api/v1/requests",
        headers=_auth(requester),
        json={
            "kind": "dhcp_reservation",
            "args": {"scope_id": str(scope.id), "ip_address": IP, "mac_address": MAC},
            "justification": "Printer needs a fixed address.",
        },
    )
    assert r.status_code == 201, r.text
    request_id = r.json()["id"]
    r = await client.post(
        f"/api/v1/requests/{request_id}/approve", headers=_auth(approver), json={}
    )
    assert r.json()["state"] == "executed", r.text

    r = await client.get(f"/api/v1/requests/{request_id}", headers=_auth(requester))

    (note,) = r.json()["result"]["warnings"]
    assert "host name" in note, note
    assert "payroll-db" not in r.text
