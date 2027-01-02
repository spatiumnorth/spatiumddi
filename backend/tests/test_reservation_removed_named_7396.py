"""A status change names the DHCP reservation it deleted (#7396).

The server deletes the reservation of an address whose status moves away from
``static_dhcp``. It did so without a word in the answer of the save, of a bulk
edit and of an address import, and the search for "select all matches" did not
say which of the addresses have a reservation.
"""

from __future__ import annotations

from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.services.ipam_io.importer import preview_address_import
from app.services.ipam_io.parser import ParsedPayload
from tests.test_reservation_sync_notice_6120 import MAC, OLD, _pair


async def test_edit_of_the_status_names_the_reservation_that_went(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    p = await _pair(db_session)

    r = await client.put(
        f"/api/v1/ipam/addresses/{p['row']}", headers=p["h"], json={"status": "allocated"}
    )

    assert r.status_code == 200, r.text
    note = r.json()["dhcp_static_warning"]
    assert note and "was removed" in note, note
    assert OLD in note and MAC in note and "printer-7" in note, note
    assert r.json()["dhcp_static_changed"] is True


async def test_bulk_edit_of_the_status_names_the_reservation_that_went(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    p = await _pair(db_session)

    r = await client.post(
        "/api/v1/ipam/addresses/bulk-edit",
        headers=p["h"],
        json={"ip_ids": [str(p["row"])], "changes": {"status": "allocated"}},
    )

    assert r.status_code == 200, r.text
    (note,) = r.json()["warnings"]
    assert "was removed" in note and OLD in note and MAC in note, note


async def test_select_all_matches_says_which_have_a_reservation(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    p = await _pair(db_session)

    r = await client.get(
        "/api/v1/ipam/addresses/search/ids", headers=p["h"], params={"q": "printer-7"}
    )

    assert r.status_code == 200, r.text
    assert r.json()["reservation_ids"] == [str(p["row"])]


async def test_import_preview_marks_the_row_whose_reservation_goes(
    db_session: AsyncSession,
) -> None:
    p = await _pair(db_session)

    async def _details(status: str, strategy: str) -> list[dict]:
        preview = await preview_address_import(
            db_session,
            ParsedPayload(addresses=[{"address": OLD, "status": status}]),
            subnet_id=p["subnet"],
            strategy=strategy,  # type: ignore[arg-type]
        )
        return [row.details for row in (*preview.updates, *preview.conflicts)]

    (moved,) = await _details("allocated", "overwrite")
    assert OLD in moved["dhcp_static_removes"]
    (kept,) = await _details("static_dhcp", "overwrite")
    assert "dhcp_static_removes" not in kept
    (skipped,) = await _details("allocated", "skip")
    assert "dhcp_static_removes" not in skipped
