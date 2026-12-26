"""#6490 — a record request and the zone's DNS provider.

An approved record the provider did not take says so to both people, and the
portal refuses what the record create refuses: a TTL or a type the group's
provider cannot carry.
"""

from __future__ import annotations

from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token
from app.models.dns import DNSServer, DNSServerGroup, DNSZone
from tests.test_operation_create_ip_dns_2900 import _user
from tests.test_request_resource_picker import REQUESTER_PERMS, _enable_module
from tests.test_request_resource_picker import _user as _portal_user


class _RefusingDriver:
    async def apply_record_change(self, _server: Any, _change: Any) -> None:
        raise RuntimeError("REFUSED by ns1.internal")

    async def apply_record_changes(self, _server: Any, _changes: Any) -> list[Any]:
        raise RuntimeError("REFUSED by ns1.internal")


async def _zone(db: AsyncSession, driver: str) -> DNSZone:
    grp = DNSServerGroup(name=f"g-{driver}")
    db.add(grp)
    await db.flush()
    db.add(
        DNSServer(
            group_id=grp.id,
            driver=driver,
            host="10.0.0.1",
            name=f"srv-{driver}",
            is_primary=True,
            is_enabled=True,
        )
    )
    zone = DNSZone(
        group_id=grp.id,
        name=f"{driver.replace('_', '-')}.example.",
        zone_type="primary",
        kind="forward",
        primary_ns="ns1.example.",
        admin_email="admin.example.",
    )
    db.add(zone)
    await db.commit()
    return zone


def _record(zone: DNSZone, **over: Any) -> dict[str, Any]:
    args = {"zone_id": str(zone.id), "name": "app", "record_type": "A", "value": "192.0.2.11"}
    return {"kind": "dns_record", "args": {**args, **over}, "justification": "needed"}


async def _requester_hdr(db: AsyncSession) -> dict[str, str]:
    await _enable_module(db)
    _, token = await _portal_user(
        db, permissions=REQUESTER_PERMS + [{"action": "read", "resource_type": "dns_zone"}]
    )
    await db.commit()
    return {"Authorization": f"Bearer {token}"}


async def _approver(db: AsyncSession) -> dict[str, str]:
    admin = await _user(db, "boss")
    await db.commit()
    return {"Authorization": f"Bearer {create_access_token(str(admin.id))}"}


@pytest.mark.asyncio
async def test_approved_record_the_provider_refused_says_so(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("app.services.dns.record_ops.get_driver", lambda _name: _RefusingDriver())
    zone = await _zone(db_session, "windows_dns")
    hdr = await _requester_hdr(db_session)
    appr = await _approver(db_session)
    made = await client.post("/api/v1/requests", headers=hdr, json=_record(zone))
    assert made.status_code == 201, made.text
    rid = made.json()["id"]

    done = await client.post(f"/api/v1/requests/{rid}/approve", headers=appr, json={})
    assert done.status_code == 200, done.text
    assert done.json()["state"] == "executed"
    warnings = done.json()["result"]["warnings"]
    assert any("did not accept" in w and "REFUSED" in w for w in warnings)

    mine = (await client.get(f"/api/v1/requests/{rid}", headers=hdr)).json()
    assert any("did not accept" in w for w in mine["result"]["warnings"])
    # The requester may not read DNS server groups: not the provider's words.
    assert "ns1.internal" not in str(mine["result"])


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("over", "words"),
    [
        ({"ttl": 604800}, "TTL 604800 cannot be published on cloudflare"),
        (
            {"record_type": "LOC", "value": "51 30 12.748 N 0 7 39.612 W 0.00m"},
            "LOC records require every server",
        ),
    ],
)
async def test_record_the_provider_cannot_carry_is_refused_at_submit_and_approval(
    client: AsyncClient, db_session: AsyncSession, over: dict[str, Any], words: str
) -> None:
    zone = await _zone(db_session, "cloudflare")
    hdr = await _requester_hdr(db_session)
    resp = await client.post("/api/v1/requests", headers=hdr, json=_record(zone, **over))
    assert resp.status_code == 400, resp.text
    assert words in resp.json()["detail"]

    # Queued while the group could carry it, approved after it cannot.
    server = (
        await db_session.execute(select(DNSServer).where(DNSServer.group_id == zone.group_id))
    ).scalar_one()
    server.driver = "bind9"
    await db_session.commit()
    made = await client.post("/api/v1/requests", headers=hdr, json=_record(zone, **over))
    assert made.status_code == 201, made.text
    server.driver = "cloudflare"
    await db_session.commit()

    appr = await _approver(db_session)
    done = await client.post(f"/api/v1/requests/{made.json()['id']}/approve", headers=appr, json={})
    assert done.status_code == 200, done.text
    assert done.json()["state"] == "failed"
    assert words in done.json()["error"]
