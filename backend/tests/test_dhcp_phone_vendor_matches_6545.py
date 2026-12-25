"""Curated phone vendors fill in what the phones send in option 60 (#6545)."""

from __future__ import annotations

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dhcp import DHCPServerGroup
from app.services.dhcp.option_validation import check_vendor_class_match
from app.services.dhcp.voip_options import load_catalog
from tests.test_dhcp_phone_option_validation import _headers

# vendor -> (match, an option 60 a phone of that vendor sends)
SENT = {
    "Cisco IP Phone": ("Cisco Systems, Inc. IP Phone", "Cisco Systems, Inc. IP Phone CP-8841"),
    "Avaya": ("ccp.avaya.com", "ccp.avaya.com"),
    "Mitel": ("ipphone.mitel.com", "ipphone.mitel.com"),
    "Aastra": ("AastraIPPhone", "AastraIPPhone6867i"),
}


@pytest.mark.parametrize("vendor", sorted(SENT))
def test_curated_match_is_the_start_of_what_the_phone_sends(vendor: str) -> None:
    match, sent = SENT[vendor]
    entry = next(v for v in load_catalog() if v.vendor == vendor)
    assert entry.match_hint == match
    assert sent.startswith(entry.match_hint)


def test_every_curated_match_passes_option_60_validation() -> None:
    for entry in load_catalog():
        assert entry.match_hint
        assert check_vendor_class_match(entry.match_hint) == entry.match_hint


async def test_starter_pack_stores_the_matches_and_a_rerun_adds_nothing(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _headers(db_session)
    grp = DHCPServerGroup(name="g-6545", description="")
    db_session.add(grp)
    await db_session.commit()
    url = f"/api/v1/dhcp/server-groups/{grp.id}/phone-profiles/seed-starter-pack"

    first = await client.post(url, headers=headers)
    assert first.status_code == 200, first.text
    stored = {p["name"]: p["vendor_class_match"] for p in first.json()}
    for vendor, (match, _sent) in SENT.items():
        assert stored[vendor] == match

    again = await client.post(url, headers=headers)
    assert again.status_code == 200, again.text
    assert again.json() == []
