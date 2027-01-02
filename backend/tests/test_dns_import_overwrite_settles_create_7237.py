"""#7237 — an import with Overwrite takes the copy of the server it was read from.

The zone waits for its create, which the provider refuses because of the copy an
older zone of the name left there. Once it is imported from there, deleting the
older zone for good must not take that copy.
"""

from __future__ import annotations

from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dns import DNSZone
from app.services.dns import record_ops
from tests.dns_hosted_stand_ins import install
from tests.test_dns_hosted_existing_zone_7080 import ZONE, _group, _headers

BODY = {
    "name": ZONE,
    "zone_type": "primary",
    "kind": "forward",
    "primary_ns": "ns1.example.com.",
    "admin_email": "admin.example.com.",
}


@pytest.mark.parametrize("driver", ["digitalocean", "linode", "vultr"])
async def test_the_older_zone_leaves_the_imported_copy(
    db_session: AsyncSession, client: AsyncClient, monkeypatch: pytest.MonkeyPatch, driver: str
) -> None:
    world = install(monkeypatch, driver)
    h = await _headers(db_session)
    grp, srv = await _group(db_session, driver)
    await db_session.commit()
    group, server = f"/api/v1/dns/groups/{grp.id}", str(srv.id)

    async def call(method: str, path: str, expect: int, **kw: Any) -> Any:
        r = await client.request(method, path, headers=h, **kw)
        assert r.status_code == expect, r.text
        return r

    older = (await call("POST", f"{group}/zones", 201, json=BODY)).json()["id"]
    www = {"name": "www", "record_type": "A", "value": "192.0.2.80"}
    await call("POST", f"{group}/zones/{older}/records", 201, json=www)
    await call("DELETE", f"{group}/zones/{older}", 204)
    assert "example.com" in world.zones

    await call("PUT", f"{group}/servers/{server}", 200, json={"is_enabled": False})
    zone_id = (await call("POST", f"{group}/zones", 201, json=BODY)).json()["id"]
    await call("PUT", f"{group}/servers/{server}", 200, json={"is_enabled": True})
    zone = await db_session.get(DNSZone, zone_id, populate_existing=True)
    assert zone is not None
    await record_ops._ensure_zone_at_provider(db_session.bind, zone.id)
    await db_session.refresh(zone)
    assert zone.agentless_create_due_at is not None  # refused: it still waits

    target = str(grp.id)
    plan = await call(
        "POST",
        "/api/v1/dns/import/cloud/preview",
        200,
        json={"server_id": server, "target_group_id": target},
    )
    done = await call(
        "POST",
        "/api/v1/dns/import/cloud/commit",
        200,
        json={
            "target_group_id": target,
            "plan": plan.json(),
            "conflict_actions": {ZONE: {"action": "overwrite"}},
        },
    )
    assert done.json()["zones"][0]["action_taken"] == "overwrote", done.text
    await db_session.refresh(zone)
    assert zone.agentless_create_due_at is None and not zone.agentless_create_error

    kept = await call("DELETE", f"/api/v1/admin/trash/dns_zone/{older}", 204)
    assert "example.com" in world.zones
    assert "X-Provider-Copies-Kept" in kept.headers
