"""#7084 — what changes while a server without an agent is turned off is owed
to it, and sent when it is turned on again.

The providers are the in-memory ones of ``test_dns_agentless_delayed_change_7083``
with the zone create / delete added. Records and zones change through the REST
API, as they do for an operator.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.drivers.dns._cloud_base import CloudDNSConflictError
from app.drivers.dns.cloudflare import CloudflareDNSDriver
from app.drivers.dns.digitalocean import DigitalOceanDNSDriver
from app.drivers.dns.route53 import Route53DNSDriver
from app.drivers.dns.technitium_api import TechnitiumAPIDriver
from app.drivers.dns.windows import WindowsDNSDriver
from app.models.auth import User
from app.models.dns import DNSRecordOp, DNSServer, DNSZone
from app.services import acme as acme_svc
from app.services.dns.agentless_held import zones_owed_a_delete
from tests.test_dns_agentless_delayed_change_7083 import (
    DRIVERS,
    ZONE,
    Site,
    Zone,
    _install,
    _site,
)

_CLASSES = {
    "digitalocean": DigitalOceanDNSDriver,
    "cloudflare": CloudflareDNSDriver,
    "route53": Route53DNSDriver,
    "technitium_api": TechnitiumAPIDriver,
    "windows_dns": WindowsDNSDriver,
}


def _zone_writes(monkeypatch: pytest.MonkeyPatch, driver: str, provider: Zone) -> None:
    """The provider's zone create and delete. A create over a zone that is there
    ends as it does in that driver: Cloudflare and Windows DNS answer that nothing
    changed, the others refuse it."""

    async def apply_zone_change(_self: Any, _server: Any, _zone: Any, op: str, **_kw: Any) -> bool:
        if provider.down:
            raise RuntimeError("provider unreachable")
        provider.writes += 1
        if op == "create":
            if provider.exists and driver in ("cloudflare", "windows_dns"):
                return False
            if provider.exists:
                raise CloudDNSConflictError("a zone of this name already exists")
            provider.exists, provider.rows = True, []
        else:
            if not provider.exists:
                return False
            provider.exists, provider.rows = False, []
        return True

    async def apply_zone_apex(_self: Any, *_a: Any, **_kw: Any) -> None:
        return None

    monkeypatch.setattr(_CLASSES[driver], "apply_zone_change", apply_zone_change)
    if driver == "technitium_api":
        monkeypatch.setattr(TechnitiumAPIDriver, "apply_zone_apex", apply_zone_apex)


class Operator:
    """The routes an operator drives."""

    def __init__(self, client: AsyncClient, site: Site, headers: dict[str, str]) -> None:
        self.client, self.site, self.headers = client, site, headers
        self.group = f"/api/v1/dns/groups/{site.server.group_id}"
        self.zone_id = str(site.zone.id)

    async def call(self, method: str, path: str, expect: int, **kw: Any) -> Any:
        resp = await self.client.request(method, self.group + path, headers=self.headers, **kw)
        assert resp.status_code == expect, resp.text
        return resp.json() if resp.content else None

    async def enabled(self, on: bool) -> None:
        await self.call("PUT", f"/servers/{self.site.server.id}", 200, json={"is_enabled": on})

    async def add(self, name: str, value: str) -> Any:
        return await self.call(
            "POST",
            f"/zones/{self.zone_id}/records",
            201,
            json={"name": name, "record_type": "A", "value": value},
        )

    async def edit(self, record: Any, value: str) -> Any:
        return await self.call(
            "PUT", f"/zones/{self.zone_id}/records/{record['id']}", 200, json={"value": value}
        )

    async def delete(self, record: Any) -> None:
        await self.call("DELETE", f"/zones/{self.zone_id}/records/{record['id']}", 204)

    async def make_zone(self) -> None:
        zone = await self.call(
            "POST",
            "/zones",
            201,
            json={
                "name": ZONE,
                "zone_type": "primary",
                "kind": "forward",
                "primary_ns": "ns1.example.test.",
                "admin_email": "admin.example.test.",
            },
        )
        self.zone_id = zone["id"]

    async def delete_zone(self) -> None:
        await self.call("DELETE", f"/zones/{self.zone_id}?permanent=true", 204)


async def _operator(
    client: AsyncClient, db: AsyncSession, monkeypatch: pytest.MonkeyPatch, driver: str
) -> tuple[Operator, Zone]:
    provider = Zone()
    _install(monkeypatch, driver, provider)
    _zone_writes(monkeypatch, driver, provider)
    site = await _site(db, driver)
    user = User(
        username=f"u-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.test",
        display_name="Admin",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    db.add(user)
    await db.commit()
    headers = {"Authorization": f"Bearer {create_access_token(str(user.id))}"}
    return Operator(client, site, headers), provider


async def _no_zone_yet(site: Site) -> None:
    await site.db.delete(site.zone)
    await site.db.commit()


async def _op_states(site: Site) -> list[tuple[str, str]]:
    return [(op.op, op.state) for op in await site.ops()]


async def _zone_ops(site: Site) -> list[tuple[str, str]]:
    return [o for o in await _op_states(site) if o[0].startswith("zone_")]


@pytest.fixture(params=DRIVERS)
async def rig(
    request: pytest.FixtureRequest,
    client: AsyncClient,
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
) -> tuple[Operator, Zone]:
    return await _operator(client, db_session, monkeypatch, request.param)


# ── Pause (#7092) ───────────────────────────────────────────────────────


async def test_a_paused_server_is_written_to_only_after_resume(
    rig: tuple[Operator, Zone],
) -> None:
    op, provider = rig
    www = await op.add("www", "192.0.2.10")
    await op.call("POST", f"/servers/{op.site.server.id}/pause", 200, json={"reason": "move"})
    provider.writes = 0

    edited = await op.edit(www, "192.0.2.20")
    await op.add("test", "192.0.2.30")
    await op.site.sweep()

    assert provider.writes == 0
    assert "paused" in edited["provider_warning"]

    await op.call("POST", f"/servers/{op.site.server.id}/resume", 200)
    await op.site.sweep()

    assert provider.at("www") == ["192.0.2.20"]
    assert provider.at("test") == ["192.0.2.30"]


async def test_zones_are_held_while_paused(rig: tuple[Operator, Zone]) -> None:
    op, provider = rig
    await op.add("www", "192.0.2.10")
    await op.call("POST", f"/servers/{op.site.server.id}/pause", 200, json={})
    await op.delete_zone()
    await op.site.sweep()
    assert provider.exists and provider.at("www") == ["192.0.2.10"]

    await op.call("POST", f"/servers/{op.site.server.id}/resume", 200)
    await op.site.sweep()

    assert not provider.exists


# ── The issue's table ───────────────────────────────────────────────────


async def test_records_changed_while_off_reach_the_server_once_on(
    rig: tuple[Operator, Zone],
) -> None:
    op, provider = rig
    www = await op.add("www", "192.0.2.10")
    mail = await op.add("mail", "192.0.2.10")
    await op.enabled(False)
    provider.writes = 0

    edited = await op.edit(www, "192.0.2.20")
    await op.delete(mail)
    added = await op.add("test", "192.0.2.30")
    await op.site.sweep()

    assert provider.writes == 0
    assert "turned off" in edited["provider_warning"]
    assert "turned off" in added["provider_warning"]
    assert [s for _o, s in await _op_states(op.site)].count("pending") == 3

    await op.enabled(True)
    assert provider.writes == 0, "the request that ticks the box sends nothing"
    await op.site.sweep()

    assert provider.at("www") == ["192.0.2.20"]
    assert provider.at("mail") == []
    assert provider.at("test") == ["192.0.2.30"]
    assert {s for _o, s in await _op_states(op.site)} <= {"applied", "superseded"}


async def test_a_change_waiting_before_the_pause_gives_way(
    rig: tuple[Operator, Zone],
) -> None:
    op, provider = rig
    www = await op.add("www", "192.0.2.10")
    provider.down = True
    await op.edit(www, "192.0.2.20")
    await op.enabled(False)
    provider.down = False
    await op.edit(www, "192.0.2.30")
    await op.enabled(True)
    await op.site.sweep()

    assert provider.at("www") == ["192.0.2.30"]


async def test_a_change_right_after_turning_on_wins(rig: tuple[Operator, Zone]) -> None:
    op, provider = rig
    www = await op.add("www", "192.0.2.10")
    await op.enabled(False)
    await op.edit(www, "192.0.2.20")
    await op.enabled(True)
    await op.edit(www, "192.0.2.30")
    await op.site.sweep()

    assert provider.at("www") == ["192.0.2.30"]
    assert {s for _o, s in await _op_states(op.site)} <= {"applied", "superseded"}


async def test_many_changes_are_one_write_a_name_and_bounded_a_pass(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    op, provider = await _operator(client, db_session, monkeypatch, "route53")
    site = op.site
    records = [await site.add(f"h{i:03}", "192.0.2.1") for i in range(150)]
    await op.enabled(False)
    for n in (2, 3):
        for r in records:
            await site.edit(r, f"192.0.2.{n}")
    provider.writes = 0
    await op.enabled(True)

    await site.sweep(passes=1)
    assert 0 < provider.writes <= 150, "one pass takes a bounded number of ops"
    await site.sweep()

    assert provider.writes == 150
    assert [provider.at(f"h{i:03}") for i in range(150)] == [["192.0.2.3"]] * 150
    assert {s for _o, s in await _op_states(site)} <= {"applied", "superseded"}


# ── Zones ───────────────────────────────────────────────────────────────


async def test_a_zone_made_while_off_is_created_with_its_records(
    rig: tuple[Operator, Zone],
) -> None:
    op, provider = rig
    await _no_zone_yet(op.site)
    provider.exists = False
    await op.enabled(False)
    await op.make_zone()
    await op.add("www", "192.0.2.10")
    await op.site.sweep()
    assert not provider.exists and provider.writes == 0
    assert ("zone_create", "pending") in await _op_states(op.site)
    zone = await op.site.db.get(DNSZone, uuid.UUID(op.zone_id), populate_existing=True)
    assert zone is not None and "turned off" in (zone.agentless_create_error or "")

    await op.enabled(True)
    await op.site.sweep()

    assert provider.exists
    assert provider.at("www") == ["192.0.2.10"]
    assert {s for _o, s in await _op_states(op.site)} <= {"applied", "superseded"}


async def test_a_zone_made_while_off_is_not_written_into_one_already_there(
    rig: tuple[Operator, Zone],
) -> None:
    """The provider holds a zone of the name that SpatiumDDI did not make."""
    op, provider = rig
    await _no_zone_yet(op.site)
    provider.add("www", "A", "192.0.2.99")
    await op.enabled(False)
    await op.make_zone()
    await op.add("www", "192.0.2.10")
    await op.enabled(True)
    await op.site.sweep()

    assert provider.at("www") == ["192.0.2.99"]
    zone = await op.site.db.get(DNSZone, uuid.UUID(op.zone_id), populate_existing=True)
    assert zone is not None and "already exists" in (zone.agentless_create_error or "")
    assert ("zone_create", "pending") in await _op_states(op.site)


async def test_a_zone_deleted_while_off_is_deleted_at_the_server(
    rig: tuple[Operator, Zone],
) -> None:
    op, provider = rig
    await op.add("www", "192.0.2.10")
    await op.enabled(False)
    await op.delete_zone()
    await op.site.sweep()
    assert provider.exists
    assert await _zone_ops(op.site) == [("zone_delete", "pending")]
    # Not imported back by a Sync with Servers made before the delete is sent.
    assert await zones_owed_a_delete(op.site.db, op.site.server.id) == {ZONE.rstrip(".")}

    resp = await op.client.get(
        f"/api/v1/dns/servers/{op.site.server.id}/pending-ops", headers=op.headers
    )
    listed = resp.json()
    held = next(o for o in listed["items"] if o["op"] == "zone_delete")
    assert "managed" not in held["record"] and "turned off" in held["last_error"]

    await op.enabled(True)
    await op.site.sweep()

    assert not provider.exists
    assert await _zone_ops(op.site) == [("zone_delete", "applied")]


async def test_a_zone_the_server_never_had_is_left_alone(
    rig: tuple[Operator, Zone],
) -> None:
    op, provider = rig
    await _no_zone_yet(op.site)
    provider.add("www", "A", "192.0.2.99")
    await op.enabled(False)
    await op.make_zone()
    await op.delete_zone()
    await op.enabled(True)
    await op.site.sweep()

    assert provider.exists and provider.at("www") == ["192.0.2.99"]
    assert await _zone_ops(op.site) == []


async def test_a_zone_deleted_and_made_again_while_off_starts_clean(
    rig: tuple[Operator, Zone],
) -> None:
    op, provider = rig
    await op.add("old", "192.0.2.10")
    await op.enabled(False)
    await op.delete_zone()
    await op.make_zone()
    await op.add("new", "192.0.2.20")
    await op.enabled(True)
    await op.site.sweep()

    assert provider.exists
    assert provider.at("old") == [] and provider.at("new") == ["192.0.2.20"]
    assert {s for _o, s in await _op_states(op.site)} <= {"applied", "superseded"}


async def test_a_zone_in_the_trash_is_left_as_at_a_server_that_is_on(
    rig: tuple[Operator, Zone],
) -> None:
    op, provider = rig
    await op.add("www", "192.0.2.10")
    await op.enabled(False)
    await op.call("DELETE", f"/zones/{op.zone_id}", 204)
    await op.enabled(True)
    await op.site.sweep()

    assert provider.exists and provider.at("www") == ["192.0.2.10"]
    ops = (
        await op.site.db.execute(select(DNSRecordOp.op).where(DNSRecordOp.op == "zone_delete"))
    ).all()
    assert ops == []


# ── A zone that was refused is not SpatiumDDI's to delete ───────────────


async def _refused_zone(op: Operator, provider: Zone) -> None:
    """A zone made while off, of which the provider has one already."""
    await _no_zone_yet(op.site)
    provider.add("handmade", "A", "192.0.2.99")
    await op.enabled(False)
    await op.make_zone()
    await op.enabled(True)
    await op.site.sweep()


async def test_deleting_a_refused_zone_leaves_the_one_at_the_server(
    rig: tuple[Operator, Zone],
) -> None:
    op, provider = rig
    await _refused_zone(op, provider)

    await op.delete_zone()
    await op.site.sweep()

    assert provider.exists and provider.at("handmade") == ["192.0.2.99"]
    assert await _zone_ops(op.site) == []


@pytest.mark.parametrize("driver", ["cloudflare", "windows_dns"])
async def test_a_copy_made_through_another_server_is_ours(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, driver: str
) -> None:
    """Two servers of one account (or one AD domain): the one that is on makes
    the zone, and the other finds it there when it is turned on."""
    op, provider = await _operator(client, db_session, monkeypatch, driver)
    monkeypatch.setattr(_CLASSES[driver], "provider_identity", lambda _self, _srv: "one account")
    await _no_zone_yet(op.site)
    provider.exists = False
    first = op.site.server
    other = DNSServer(
        group_id=first.group_id,
        name=f"other-{uuid.uuid4().hex[:6]}",
        driver=driver,
        host=first.host,
        port=first.port,
        credentials_encrypted=first.credentials_encrypted,
        is_enabled=True,
    )
    db_session.add(other)
    await db_session.commit()
    await op.enabled(False)
    await op.make_zone()
    assert provider.exists
    await op.enabled(True)
    await op.site.sweep()

    zone = await op.site.db.get(DNSZone, uuid.UUID(op.zone_id), populate_existing=True)
    assert zone is not None and not zone.agentless_create_error
    assert ("zone_create", "applied") in await _op_states(op.site)


async def test_records_refused_with_their_zone_are_sent_once_it_is_made(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    op, provider = await _operator(client, db_session, monkeypatch, "cloudflare")
    await _no_zone_yet(op.site)
    provider.add("handmade", "A", "192.0.2.99")
    await op.enabled(False)
    await op.make_zone()
    await op.add("www", "192.0.2.10")
    await op.enabled(True)
    await op.site.sweep(passes=10)
    assert ("create", "failed") in await _op_states(op.site)

    # The operator removes the zone that was in the way.
    provider.exists, provider.rows = False, []
    await op.site.sweep()

    assert provider.at("www") == ["192.0.2.10"]
    assert ("create", "applied") in await _op_states(op.site)


async def test_a_new_zone_waits_for_the_delete_of_the_old_one_on_the_wire(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    op, provider = await _operator(client, db_session, monkeypatch, "cloudflare")
    await op.enabled(False)
    await op.delete_zone()
    await op.make_zone()
    delete = next(o for o in await op.site.ops() if o.op == "zone_delete")
    delete.state = "in_flight"
    delete.next_attempt_at = datetime.now(UTC) + timedelta(hours=5)
    await op.site.db.commit()
    await op.enabled(True)
    provider.writes = 0

    await op.site.sweep(passes=1)

    assert provider.writes == 0


# ── ACME DNS-01 ─────────────────────────────────────────────────────────


@pytest.mark.parametrize("how", ["off", "paused"])
async def test_an_acme_retry_does_not_report_a_held_record_as_live(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, how: str
) -> None:
    async def short(*_a: Any, **_kw: Any) -> float:
        return 1.0

    monkeypatch.setattr(acme_svc, "apply_timeout_for", short)
    op, provider = await _operator(client, db_session, monkeypatch, "cloudflare")
    registered = await client.post(
        "/api/v1/acme/register", json={"zone_id": op.zone_id}, headers=op.headers
    )
    assert registered.status_code == 201, registered.text
    account = registered.json()
    auth = {"X-Api-User": account["username"], "X-Api-Key": account["password"]}
    body = {"subdomain": account["subdomain"], "txt": "t" * 43}
    if how == "off":
        await op.enabled(False)
    else:
        await op.call("POST", f"/servers/{op.site.server.id}/pause", 200, json={})

    for _attempt in range(2):
        resp = await client.post("/api/v1/acme/update", json=body, headers=auth)
        assert resp.status_code == 504, resp.text
    assert provider.at(account["subdomain"], "TXT") == []
