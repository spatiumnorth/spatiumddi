"""#5925: restoring a scope must not undo an address edit that skipped its reservation.

A user with subnet write but no ``dhcp_static`` grant edits an address its scope's
delete kept. The reservation is left as it was, with a warning, so the Restore
must not copy it back over the address.
"""

from __future__ import annotations

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dhcp import DHCPScope, DHCPServerGroup, DHCPStaticAssignment
from app.models.ipam import IPAddress
from tests.test_address_edit_trashed_reservation_5651 import NEW_MAC, _setup_trashed, _statics
from tests.test_dhcp_static_readdress_live_lease import MAC, OLD, _reservation, _row, _scope
from tests.test_ipam_static_dhcp_1628 import _IPAM_WRITE, _user_with_perms


async def _restore(client: AsyncClient, h: dict[str, str], scope_id: object) -> list[str]:
    r = await client.post(f"/api/v1/admin/trash/dhcp_scope/{scope_id}/restore", headers=h)
    assert r.status_code == 200, r.text
    return list(r.json()["warnings"])


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "edit, kept",
    [
        ({"mac_address": NEW_MAC, "hostname": "host-2"}, ("static_dhcp", NEW_MAC, "host-2")),
        ({"status": "allocated"}, ("allocated", MAC, "printer-7")),
    ],
)
async def test_restore_keeps_an_edit_the_reservation_did_not_get(
    client: AsyncClient,
    db_session: AsyncSession,
    edit: dict[str, str],
    kept: tuple[str, str, str],
) -> None:
    admin, _subnet_id, scope_id, row_id = await _setup_trashed(client, db_session)
    _, editor = await _user_with_perms(db_session, _IPAM_WRITE)
    await db_session.commit()
    r = await client.put(f"/api/v1/ipam/addresses/{row_id}", headers=editor, json=edit)
    assert r.status_code == 200, r.text
    assert "dhcp_static" in (r.json()["dhcp_static_warning"] or "")

    warnings = await _restore(client, admin, scope_id)

    assert any("out of step" in w and OLD in w and MAC in w for w in warnings), warnings
    db_session.expire_all()
    row = await db_session.get(IPAddress, row_id)
    assert row is not None
    assert (row.status, str(row.mac_address), row.hostname) == kept
    link = row.static_assignment_id
    (st,) = await _statics(db_session)
    assert st.deleted_at is None and link == str(st.id) and st.ip_address_id == row_id
    assert str(st.mac_address) == MAC and st.hostname == "printer-7"


@pytest.mark.asyncio
async def test_restore_of_an_unedited_kept_address_says_nothing(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    admin, _subnet_id, scope_id, row_id = await _setup_trashed(client, db_session)

    warnings = await _restore(client, admin, scope_id)

    assert not any("out of step" in w for w in warnings), warnings
    db_session.expire_all()
    row = await db_session.get(IPAddress, row_id)
    assert row is not None and row.status == "static_dhcp" and str(row.mac_address) == MAC


@pytest.mark.asyncio
@pytest.mark.parametrize("may_read_scope", [True, False])
async def test_duplicate_mac_warning_names_the_scope(
    client: AsyncClient, db_session: AsyncSession, may_read_scope: bool
) -> None:
    grp = DHCPServerGroup(name="g-5925")
    db_session.add(grp)
    await db_session.flush()
    subnet, scope = await _scope(db_session, grp)
    await _reservation(db_session, scope)
    _, other = await _scope(db_session, grp, network="10.1.0.0/24")
    other.name = "Printers floor 2"
    db_session.add(
        DHCPStaticAssignment(
            scope_id=other.id, ip_address="10.1.0.5", mac_address=NEW_MAC, hostname="x"
        )
    )
    row = await _row(db_session, subnet, OLD)
    assert row is not None
    perms = [*_IPAM_WRITE, {"action": "write", "resource_type": "dhcp_static"}]
    if may_read_scope:
        perms.append({"action": "read", "resource_type": "dhcp_scope"})
    _, editor = await _user_with_perms(db_session, perms)
    other_id = other.id
    await db_session.commit()

    r = await client.put(
        f"/api/v1/ipam/addresses/{row.id}", headers=editor, json={"mac_address": NEW_MAC}
    )

    assert r.status_code == 200, r.text
    warning = r.json()["dhcp_static_warning"] or ""
    expected = "Printers floor 2" if may_read_scope else str(other_id)
    assert f"(scope {expected})" in warning, warning


@pytest.mark.asyncio
async def test_restore_keeps_an_edit_refused_for_a_duplicate_mac(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """The other way an edit misses its reservation: another one holds the MAC."""
    admin, _subnet_id, scope_id, row_id = await _setup_trashed(client, db_session)
    trashed = await db_session.get(DHCPScope, scope_id, execution_options={"include_deleted": True})
    assert trashed is not None
    grp = await db_session.get(DHCPServerGroup, trashed.group_id)
    _, other = await _scope(db_session, grp, network="10.1.0.0/24")
    db_session.add(
        DHCPStaticAssignment(
            scope_id=other.id, ip_address="10.1.0.5", mac_address=NEW_MAC, hostname="x"
        )
    )
    await db_session.commit()
    r = await client.put(
        f"/api/v1/ipam/addresses/{row_id}", headers=admin, json={"mac_address": NEW_MAC}
    )
    assert r.status_code == 200, r.text
    assert "already reserved" in (r.json()["dhcp_static_warning"] or "")

    warnings = await _restore(client, admin, scope_id)

    assert any("out of step" in w and MAC in w for w in warnings), warnings
    db_session.expire_all()
    row = await db_session.get(IPAddress, row_id)
    assert row is not None and str(row.mac_address) == NEW_MAC
