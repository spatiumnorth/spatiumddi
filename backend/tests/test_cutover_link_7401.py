"""An item added before its import is linked by a plain Discover (#7401)."""

from __future__ import annotations

from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token
from app.models.dhcp import DHCPScope
from app.models.dns import DNSZone
from app.models.feature_module import FeatureModule
from app.services.cutover import plans as plans_mod
from tests.test_cutover import (
    _dhcp_side,
    _dns_side,
    _FakeDHCPDriver,
    _FakeDNSDriver,
    _plan_with_item,
    _user,
    _windows_scope,
)


async def _world(
    db: AsyncSession, monkeypatch: pytest.MonkeyPatch, kind: str
) -> tuple[str, dict[str, str], Any, Any]:
    """An unlinked item whose zone / scope exists by now, and the API to it."""
    db.add(FeatureModule(id="migration.cutover", enabled=True))
    user = await _user(db)
    target: DNSZone | DHCPScope
    if kind == "dns_zone":
        dns_group, dns_source, _managed, target = await _dns_side(db)
        driver = _FakeDNSDriver(zones=[{"name": "Corp.Example", "dynamic_update": "None"}])
        monkeypatch.setattr(plans_mod, "get_driver", lambda _d: driver)
        plan, item = await _plan_with_item(
            db,
            kind=kind,
            source_ref="corp.example",
            user=user,
            source_dns=dns_source,
            dns_group_id=dns_group.id,
        )
    else:
        group, dhcp_source, target, _subnet = await _dhcp_side(db)
        windows = _FakeDHCPDriver(scopes=[_windows_scope()])
        monkeypatch.setattr(plans_mod, "WindowsDHCPReadOnlyDriver", lambda: windows)
        plan, item = await _plan_with_item(
            db,
            kind=kind,
            source_ref="10.20.0.0",
            user=user,
            source_dhcp=dhcp_source,
            dhcp_group_id=group.id,
        )
    await db.commit()
    headers = {"Authorization": f"Bearer {create_access_token(str(user.id))}"}
    return f"/api/v1/migration/cutover/plans/{plan.id}", headers, item, target


@pytest.mark.parametrize(("kind", "field"), [("dns_zone", "zone_id"), ("dhcp_scope", "scope_id")])
async def test_discover_links_an_item_added_before_the_import(
    db_session: AsyncSession,
    client: AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
    kind: str,
    field: str,
) -> None:
    base, headers, item, target = await _world(db_session, monkeypatch, kind)
    ref = item.source_ref

    res = await client.post(f"{base}/discover", headers=headers)
    assert res.status_code == 200, res.text
    assert res.json()["linked"] == [ref]

    stored = (await client.get(base, headers=headers)).json()["items"][0]
    assert stored[field] == str(target.id)
    assert stored["stage"] == "pending"
    assert not [b for b in stored["blockers"] if b["code"].startswith("no_target")]
    events = (await client.get(f"{base}/events", headers=headers)).json()
    assert [e["summary"] for e in events] == ["Linked 1 item(s) to their SpatiumDDI zone / scope"]

    again = await client.post(f"{base}/discover", headers=headers)
    assert again.json()["linked"] == []


async def test_add_with_a_target_links_the_item_already_there(
    db_session: AsyncSession, client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    base, headers, item, zone = await _world(db_session, monkeypatch, "dns_zone")

    res = await client.post(
        f"{base}/items",
        headers=headers,
        json={
            "items": [{"kind": "dns_zone", "source_ref": item.source_ref, "zone_id": str(zone.id)}]
        },
    )
    assert res.status_code == 201, res.text
    assert [i["zone_id"] for i in res.json()] == [str(zone.id)]


async def test_an_unlinked_item_is_told_a_step_that_works(
    db_session: AsyncSession, client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    base, headers, item, _zone = await _world(db_session, monkeypatch, "dns_zone")

    res = await client.post(
        f"{base}/items/{item.id}/ttl-preflight/preview",
        headers=headers,
        json={"target_ttl": 300},
    )
    assert res.status_code == 422
    assert "run Discover to link it" in res.json()["detail"]
