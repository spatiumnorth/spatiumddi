"""An ``fqdn`` outside the subnet's zone: the refusal names that zone only to a
reader of it, and never in the reason stored on a request."""

from __future__ import annotations

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dns import DNSZone
from app.models.ipam import Subnet
from tests.test_operation_create_ip_dns_2900 import _subnet_with_zone, _user
from tests.test_portal_address_cname_3647 import _requester_hdr


def _body(sid: str, fqdn: str, **more: str) -> dict:
    args = {"subnet_id": sid, "address": "10.98.5.44", "fqdn": fqdn, **more}
    return {"kind": "ip_address", "args": args, "justification": "needed"}


@pytest.mark.asyncio
async def test_submit_refusal_names_no_zone_to_a_requester_without_read(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    admin = await _user(db_session, "admin")
    sid, zone, _ = await _subnet_with_zone(db_session, client, admin)
    name = zone.name.rstrip(".")
    hdr = await _requester_hdr(db_session)

    for body in (
        _body(sid, "web.elsewhere.example"),
        _body(sid, f"web.{name}", hostname="api"),
    ):
        resp = await client.post("/api/v1/requests", headers=hdr, json=body)
        assert resp.status_code == 400, resp.text
        # The second body's fqdn carries the zone: the requester's own words.
        detail = resp.json()["detail"].replace(body["args"]["fqdn"], "")
        assert name not in detail


@pytest.mark.asyncio
async def test_recheck_and_failed_approval_keep_the_new_zone_from_the_requester(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    admin = await _user(db_session, "admin")
    sid, zone, appr = await _subnet_with_zone(db_session, client, admin)
    old = zone.name.rstrip(".")
    group_id = zone.group_id
    hdr = await _requester_hdr(db_session)
    made = await client.post("/api/v1/requests", headers=hdr, json=_body(sid, f"printer.{old}"))
    assert made.status_code == 201, made.text
    url = f"/api/v1/requests/{made.json()['id']}"

    moved = DNSZone(
        group_id=group_id,
        name="moved-to.example.",
        zone_type="primary",
        kind="forward",
        primary_ns="ns1.example.",
        admin_email="admin.example.",
    )
    db_session.add(moved)
    await db_session.flush()
    subnet = await db_session.get(Subnet, sid)
    assert subnet is not None
    subnet.dns_zone_id = str(moved.id)
    await db_session.commit()

    mine = (await client.get(f"{url}/current-preview", headers=hdr)).json()
    assert mine["ok"] is False and "moved-to" not in mine["detail"]
    theirs = (await client.get(f"{url}/current-preview", headers=appr)).json()
    assert "moved-to.example" in theirs["detail"]

    done = await client.post(f"{url}/approve", headers=appr, json={})
    assert done.json()["state"] == "failed", done.text
    stored = (await client.get(url, headers=hdr)).json()
    assert "moved-to" not in stored["error"]
    assert "not a name in the DNS zone bound to this subnet" in stored["error"]
