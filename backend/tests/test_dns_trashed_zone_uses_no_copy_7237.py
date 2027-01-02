"""#7237 — a zone that was never made at the provider does not keep the copy of
a later zone of its name from being deleted.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dns import DNSZone
from tests.test_dns_agentless_server_off_7084 import Operator, _no_zone_yet, _operator

DRIVERS = ("cloudflare", "digitalocean", "route53")


async def _never_made_in_the_trash(
    client: AsyncClient, db: AsyncSession, monkeypatch: pytest.MonkeyPatch, driver: str
) -> tuple[Operator, Any, str]:
    op, provider = await _operator(client, db, monkeypatch, driver)
    await _no_zone_yet(op.site)
    provider.exists = False
    await op.enabled(False)
    await op.make_zone()
    first = op.zone_id
    await op.call("DELETE", f"/zones/{first}", 204)
    await op.enabled(True)
    return op, provider, first


@pytest.mark.parametrize("driver", DRIVERS)
@pytest.mark.parametrize("to_trash_first", [False, True])
async def test_the_later_zone_is_deleted_at_the_provider(
    client: AsyncClient,
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    driver: str,
    to_trash_first: bool,
) -> None:
    op, provider, first = await _never_made_in_the_trash(client, db_session, monkeypatch, driver)
    await op.make_zone()
    await op.add("www", "192.0.2.10")
    await op.site.sweep()
    assert provider.exists

    if to_trash_first:
        await op.call("DELETE", f"/zones/{op.zone_id}", 204)
        url = f"/api/v1/admin/trash/dns_zone/{op.zone_id}"
        resp = await client.delete(url, headers=op.headers)
        assert resp.status_code == 204, resp.text
    else:
        await op.delete_zone()
    await op.site.sweep()

    assert not provider.exists

    # The first zone is still made by its own waiting create.
    resp = await client.post(f"/api/v1/admin/trash/dns_zone/{first}/restore", headers=op.headers)
    assert resp.status_code == 200, resp.text
    await op.site.sweep()
    assert provider.exists and provider.at("www") == []


@pytest.mark.parametrize("driver", DRIVERS)
async def test_a_zone_that_still_waits_itself_keeps_what_is_there(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, driver: str
) -> None:
    op, provider, _first = await _never_made_in_the_trash(client, db_session, monkeypatch, driver)
    provider.exists = True  # made by hand at the provider
    zone = DNSZone(
        id=uuid.uuid4(),
        group_id=op.site.server.group_id,
        name="example.test.",
        zone_type="primary",
        kind="forward",
        primary_ns="ns1.example.test.",
        admin_email="admin.example.test.",
        # Refused there ("a zone of this name exists"): it still waits.
        agentless_create_due_at=datetime.now(UTC) + timedelta(hours=1),
    )
    db_session.add(zone)
    await db_session.commit()
    op.zone_id = str(zone.id)

    await op.delete_zone()
    await op.site.sweep()

    assert provider.exists


@pytest.mark.parametrize("driver", DRIVERS)
async def test_a_zone_in_the_trash_that_was_made_keeps_its_copy(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, driver: str
) -> None:
    op, provider = await _operator(client, db_session, monkeypatch, driver)
    await _no_zone_yet(op.site)
    provider.exists = False
    await op.make_zone()
    await op.call("DELETE", f"/zones/{op.zone_id}", 204)
    second = DNSZone(
        id=uuid.uuid4(),
        group_id=op.site.server.group_id,
        name="example.test.",
        zone_type="primary",
        kind="forward",
        primary_ns="ns1.example.test.",
        admin_email="admin.example.test.",
        agentless_created_server_ids=[str(op.site.server.id)],
    )
    db_session.add(second)
    await db_session.commit()
    op.zone_id = str(second.id)

    resp = await client.delete(f"{op.group}/zones/{second.id}?permanent=true", headers=op.headers)
    await op.site.sweep()

    assert resp.status_code == 204, resp.text
    assert provider.exists
    assert "in the Trash" in resp.headers["X-Provider-Copies-Kept"]
