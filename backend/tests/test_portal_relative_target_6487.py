"""#6487 — a record request says where a target without its final dot points."""

from __future__ import annotations

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from tests.test_portal_dns_provider_6490 import _record, _requester_hdr, _zone


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("over", "points_to"),
    [
        (
            {"record_type": "CNAME", "value": "web.example.net"},
            "web.example.net.bind9.example.",
        ),
        ({"record_type": "MX", "value": "mail", "priority": 10}, "mail.bind9.example."),
        ({"record_type": "CNAME", "value": "web.example.net."}, None),
        ({"record_type": "A", "value": "192.0.2.11"}, None),
    ],
)
async def test_request_text_says_where_a_relative_target_points(
    client: AsyncClient, db_session: AsyncSession, over: dict, points_to: str | None
) -> None:
    zone = await _zone(db_session, "bind9")
    hdr = await _requester_hdr(db_session)
    resp = await client.post("/api/v1/requests", headers=hdr, json=_record(zone, **over))
    assert resp.status_code == 201, resp.text
    text = resp.json()["preview_text"]
    if points_to is None:
        assert "points to" not in text
    else:
        assert f"points to `{points_to}`" in text
