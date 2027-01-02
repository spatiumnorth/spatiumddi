"""#7605 — a second Unsign, with another key, keeps naming the first DS."""

from __future__ import annotations

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token
from tests.test_dnssec_unsign_order_7391 import DS, _signed_zone, _superadmin

#: The same zone signed with another policy: another key.
DS2 = "2002 13 2 " + "cd" * 32


@pytest.mark.asyncio
async def test_every_ds_left_at_the_parent_is_named_until_it_is_gone(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    zone = await _signed_zone(db_session)
    user = await _superadmin(db_session)
    await db_session.commit()
    headers = {"Authorization": f"Bearer {create_access_token(str(user.id))}"}
    base = f"/api/v1/dns/groups/{zone.group_id}/zones/{zone.id}"

    async def info() -> dict:
        r = await client.get(f"{base}/dnssec/info", headers=headers)
        assert r.status_code == 200, r.text
        return r.json()

    async def unsign() -> None:
        r = await client.post(f"{base}/dnssec/unsign", headers=headers)
        assert r.status_code == 200, r.text

    async def signed_with(ds: list[str]) -> None:
        await db_session.refresh(zone)
        zone.dnssec_enabled = True
        zone.dnssec_ds_records = ds
        await db_session.commit()

    await unsign()
    await signed_with([])
    # Nothing to compare with yet: this may be the same key again.
    assert (await info())["unsigned_ds_records"] == []
    await signed_with([DS])
    # The same key is in use again.
    assert (await info())["unsigned_ds_records"] == []
    await signed_with([DS2])
    assert (await info())["unsigned_ds_records"] == [DS]

    await unsign()
    after = await info()
    assert after["unsigned_ds_records"] == [DS2, DS]
    assert after["earlier_ds_records"] == [DS]

    r = await client.post(f"{base}/dnssec/ds-removed", json={"ds_records": [DS]}, headers=headers)
    assert r.status_code == 200, r.text
    assert r.json()["unsigned_ds_records"] == [DS2]
    assert (await info())["earlier_ds_records"] == []

    # Published and left there again: named again.
    await signed_with([DS])
    await unsign()
    assert (await info())["unsigned_ds_records"] == [DS, DS2]


def test_the_key_of_a_ds_line_with_or_without_its_owner() -> None:
    from app.services.dns.dnssec_signers import _ds_key

    assert _ds_key("z.example. IN DS 12 13 2 AB") == _ds_key("12 13 2 AB") == ("12", "13")
