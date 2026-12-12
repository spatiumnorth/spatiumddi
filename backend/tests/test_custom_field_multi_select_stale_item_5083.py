"""#5083: a multi-select change keeps an item the row holds whose option was removed."""

from __future__ import annotations

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from tests.test_custom_field_multi_select_date_4288 import _define, _setup, _subnet


@pytest.mark.asyncio
async def test_change_keeps_stored_item_no_longer_an_option_5083(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, sp, blk = await _setup(db_session)
    r = await _define(client, headers, "tier", "multi_select", ["gold", "silver", "copper"])
    fid = r.json()["id"]
    sub = await _subnet(client, headers, sp, blk, "10.1.0.0/24", tier=["gold", "copper"])
    assert sub.status_code == 201, sub.text
    sid = sub.json()["id"]
    r = await client.put(
        f"/api/v1/custom-fields/{fid}", headers=headers, json={"options": ["gold", "silver"]}
    )
    assert r.status_code == 200, r.text

    # Ticking silver while the dialog still shows copper ticked: stored as shown.
    upd = await client.put(
        f"/api/v1/ipam/subnets/{sid}",
        headers=headers,
        json={"custom_fields": {"tier": ["gold", "copper", "silver"]}},
    )
    assert upd.status_code == 200, upd.text
    got = await client.get(f"/api/v1/ipam/subnets/{sid}", headers=headers)
    assert got.json()["custom_fields"]["tier"] == ["gold", "copper", "silver"]

    # Unticking copper removes it; it cannot then be added back.
    upd = await client.put(
        f"/api/v1/ipam/subnets/{sid}",
        headers=headers,
        json={"custom_fields": {"tier": ["gold", "silver"]}},
    )
    assert upd.status_code == 200, upd.text
    again = await client.put(
        f"/api/v1/ipam/subnets/{sid}",
        headers=headers,
        json={"custom_fields": {"tier": ["gold", "silver", "copper"]}},
    )
    assert again.status_code == 422, again.text
    assert "not in its list: copper" in again.text
    got = await client.get(f"/api/v1/ipam/subnets/{sid}", headers=headers)
    assert got.json()["custom_fields"]["tier"] == ["gold", "silver"]
