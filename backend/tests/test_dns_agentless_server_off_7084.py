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
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.drivers.dns._cloud_base import CloudDNSConflictError, CloudDNSError
from app.drivers.dns.base import DNSDriver
from app.drivers.dns.cloudflare import CloudflareDNSDriver
from app.drivers.dns.digitalocean import DigitalOceanDNSDriver
from app.drivers.dns.route53 import Route53DNSDriver
from app.drivers.dns.technitium_api import TechnitiumAPIDriver
from app.drivers.dns.windows import WindowsDNSDriver
from app.models.auth import User
from app.models.dns import DNSRecordOp, DNSServer, DNSServerGroup, DNSZone
from app.services import acme as acme_svc
from app.services.dns import agentless_held, record_ops
from app.services.dns.agentless_held import zones_owed_a_delete
from app.services.dns.record_ops import note_zones_seen_at_provider
from app.tasks.prune_logs import _sweep_with_session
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

#: Drivers whose provider gives a zone (or its records) an id of its own.
_TELL_IDS = ("digitalocean", "cloudflare", "route53")


def _zone_writes(monkeypatch: pytest.MonkeyPatch, driver: str, provider: Zone) -> None:
    """The provider's zone create and delete. A create over a zone that is there
    ends as it does in that driver: Cloudflare and Windows DNS answer that nothing
    changed, DigitalOcean's API error is passed on, the others refuse it."""

    async def apply_zone_change(_self: Any, _server: Any, _zone: Any, op: str, **_kw: Any) -> bool:
        if provider.down:
            raise RuntimeError("provider unreachable")
        provider.writes += 1
        if op == "create":
            if provider.exists and driver in ("cloudflare", "windows_dns"):
                return False
            if provider.exists and driver == "digitalocean":  # Linode and Vultr too
                raise CloudDNSError("DigitalOcean API error: the domain already exists")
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

    async def zone_copy_ids(_self: Any, _server: Any, _name: str) -> frozenset[str]:
        if provider.down:
            raise RuntimeError("provider unreachable")
        return frozenset({"copy 1"}) if provider.exists else frozenset()

    monkeypatch.setattr(_CLASSES[driver], "apply_zone_change", apply_zone_change)
    if driver in _TELL_IDS:
        monkeypatch.setattr(_CLASSES[driver], "zone_copy_ids", zone_copy_ids)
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
    if op.site.server.driver != "digitalocean":  # its stand-in gives the API's own error
        assert "nothing was written to it; Sync with Servers" in zone.agentless_create_error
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


def _twin(first: DNSServer, group_id: uuid.UUID) -> DNSServer:
    return DNSServer(
        group_id=group_id,
        name=f"other-{uuid.uuid4().hex[:6]}",
        driver=first.driver,
        host=first.host,
        port=first.port,
        credentials_encrypted=first.credentials_encrypted,
        is_enabled=True,
    )


async def _group(db: AsyncSession) -> DNSServerGroup:
    group = DNSServerGroup(name=f"g-{uuid.uuid4().hex[:8]}")
    db.add(group)
    await db.flush()
    return group


async def _refused(op: Operator, provider: Zone) -> None:
    """A zone made while the server was off, refused because of a hand-made one."""
    await _no_zone_yet(op.site)
    provider.add("www", "A", "192.0.2.99")
    await op.enabled(False)
    await op.make_zone()
    await op.add("www", "192.0.2.10")
    await op.enabled(True)
    await op.site.sweep()
    assert provider.at("www") == ["192.0.2.99"]


async def _move(op: Operator, target: DNSServerGroup) -> None:
    url = f"/zones/{op.zone_id}/move"
    plan = await op.call("POST", f"{url}/preview", 200, json={"target_group_id": str(target.id)})
    await op.call(
        "POST",
        f"{url}/commit",
        200,
        json={
            "target_group_id": str(target.id),
            "confirmation_zone_name": ZONE,
            "acknowledgements": plan["required_acknowledgements"],
        },
    )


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
    db_session.add(_twin(op.site.server, op.site.server.group_id))
    await db_session.commit()
    await op.enabled(False)
    await op.make_zone()
    assert provider.exists
    await op.enabled(True)
    await op.site.sweep()

    zone = await op.site.db.get(DNSZone, uuid.UUID(op.zone_id), populate_existing=True)
    assert zone is not None and not zone.agentless_create_error
    assert ("zone_create", "applied") in await _op_states(op.site)


@pytest.mark.parametrize("one_account", [True, False])
@pytest.mark.parametrize("driver", DRIVERS)
async def test_a_server_that_is_on_gets_a_new_zones_records_while_another_is_off(
    client: AsyncClient,
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    driver: str,
    one_account: bool,
) -> None:
    """The one that made the zone is not asked to make it again, which most
    providers refuse, neither now nor after one of the waiting servers is on."""
    op, provider = await _operator(client, db_session, monkeypatch, driver)
    monkeypatch.setattr(
        _CLASSES[driver],
        "provider_identity",
        lambda _self, srv: "one account" if one_account else f"account {srv.id}",
    )
    await _no_zone_yet(op.site)
    provider.exists = False
    waiting, away = (_twin(op.site.server, op.site.server.group_id) for _ in range(2))
    waiting.is_enabled = away.is_enabled = False
    db_session.add_all([waiting, away])
    await db_session.commit()

    await op.make_zone()
    first = await op.add("www", "192.0.2.10")
    assert provider.at("www") == ["192.0.2.10"], first["provider_warning"]
    await op.site.sweep()

    await op.call("PUT", f"/servers/{waiting.id}", 200, json={"is_enabled": True})
    await op.site.sweep()
    await op.add("mail", "192.0.2.20")
    await op.site.sweep()

    assert "192.0.2.20" in provider.at("mail")
    zone = await op.site.db.get(DNSZone, uuid.UUID(op.zone_id), populate_existing=True)
    assert zone is not None
    if one_account or driver in _TELL_IDS:
        assert not zone.agentless_create_error
    else:  # the second server finds a zone there that is not known to be ours
        assert (zone.agentless_create_error or "").startswith(f"{waiting.name}: ")


@pytest.mark.parametrize("driver", _TELL_IDS)
async def test_the_primary_gets_the_waiting_records_into_the_zone_another_server_made(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, driver: str
) -> None:
    """The primary is the one that was off; two tokens of one account."""
    op, provider = await _operator(client, db_session, monkeypatch, driver)
    monkeypatch.setattr(
        _CLASSES[driver], "provider_identity", lambda _self, srv: f"account {srv.id}"
    )
    await _no_zone_yet(op.site)
    provider.exists = False
    db_session.add(_twin(op.site.server, op.site.server.group_id))
    await db_session.commit()
    await op.enabled(False)
    await op.make_zone()
    www = await op.add("www", "192.0.2.10")
    await op.edit(www, "192.0.2.20")
    assert provider.exists and provider.at("www") == []

    await op.enabled(True)
    await op.site.sweep()

    assert provider.at("www") == ["192.0.2.20"]
    added = await op.add("mail", "192.0.2.30")
    assert provider.at("mail") == ["192.0.2.30"], added["provider_warning"]
    zone = await op.site.db.get(DNSZone, uuid.UUID(op.zone_id), populate_existing=True)
    assert zone is not None and not zone.agentless_create_error


async def test_a_zone_is_deleted_where_it_is_while_another_server_never_got_it(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    op, provider = await _operator(client, db_session, monkeypatch, "digitalocean")
    await _no_zone_yet(op.site)
    provider.exists = False
    away = _twin(op.site.server, op.site.server.group_id)
    away.is_enabled = False
    db_session.add(away)
    await db_session.commit()
    await op.make_zone()
    await op.enabled(False)
    await op.delete_zone()
    assert provider.exists
    await op.enabled(True)
    await op.site.sweep()

    assert not provider.exists


async def _second_server_off(op: Operator) -> DNSServer:
    away = _twin(op.site.server, op.site.server.group_id)
    away.is_enabled = False
    op.site.db.add(away)
    await op.site.db.commit()
    return away


@pytest.mark.parametrize("in_the_trash", [False, True])
@pytest.mark.parametrize("identity", ["one", "two", None])
@pytest.mark.parametrize("driver", DRIVERS)
async def test_a_waiting_delete_leaves_the_new_zone_of_another_server(
    client: AsyncClient,
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    driver: str,
    identity: str | None,
    in_the_trash: bool,
) -> None:
    """Both servers use one account, which not every provider tells: two tokens
    of one account look like two."""
    if identity == "two" and driver not in _TELL_IDS:
        pytest.skip("two identities are two servers here")
    op, provider = await _operator(client, db_session, monkeypatch, driver)
    monkeypatch.setattr(
        _CLASSES[driver],
        "provider_identity",
        lambda _self, srv: f"account {srv.id}" if identity == "two" else identity,
    )
    away = await _second_server_off(op)
    await op.delete_zone()
    assert not provider.exists
    await op.make_zone()
    await op.add("www", "192.0.2.20")
    if in_the_trash:
        await op.call("DELETE", f"/zones/{op.zone_id}", 204)
    live = list(provider.rows)
    assert provider.exists

    provider.down = True  # nothing can be compared yet
    await op.call("PUT", f"/servers/{away.id}", 200, json={"is_enabled": True})
    await op.site.sweep()
    provider.down = False
    await op.site.sweep()

    assert provider.exists and provider.rows == live
    if driver in _TELL_IDS and not in_the_trash:
        zone = await op.site.db.get(DNSZone, uuid.UUID(op.zone_id), populate_existing=True)
        assert zone is not None and not zone.agentless_create_error


@pytest.mark.parametrize("driver", DRIVERS)
async def test_a_waiting_delete_is_sent_to_another_account(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, driver: str
) -> None:
    """The old zone in the second account is not left there with its records."""
    op, first = await _operator(client, db_session, monkeypatch, driver)
    away = await _second_server_off(op)
    second = Zone()
    second.add("old", "A", "192.0.2.10")
    accounts = {op.site.server.id: first, away.id: second}
    cls = _CLASSES[driver]

    async def apply_zone_change(_self: Any, server: Any, _zone: Any, what: str, **_kw: Any) -> bool:
        account = accounts[server.id]
        assert account.exists is (what == "delete")
        account.exists, account.rows = what == "create", []
        return True

    async def zone_copy_ids(_self: Any, server: Any, _name: str) -> frozenset[str]:
        return frozenset({str(server.id)}) if accounts[server.id].exists else frozenset()

    monkeypatch.setattr(cls, "apply_zone_change", apply_zone_change)
    monkeypatch.setattr(cls, "provider_identity", lambda _self, srv: f"account {srv.id}")
    if driver in _TELL_IDS:
        monkeypatch.setattr(cls, "zone_copy_ids", zone_copy_ids)
    await op.delete_zone()
    await op.make_zone()
    await op.add("www", "192.0.2.20")
    await op.call("PUT", f"/servers/{away.id}", 200, json={"is_enabled": True})
    await op.site.sweep()

    assert first.exists and first.at("www") == ["192.0.2.20"]
    assert second.exists and second.at("old") == []
    zone = await op.site.db.get(DNSZone, uuid.UUID(op.zone_id), populate_existing=True)
    assert zone is not None
    assert zone.agentless_create_due_at is None and not zone.agentless_create_error


async def test_a_sync_that_sees_the_zone_ends_the_refusal_for_both_servers(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    op, provider = await _operator(client, db_session, monkeypatch, "digitalocean")
    monkeypatch.setattr(DigitalOceanDNSDriver, "zone_copy_ids", DNSDriver.zone_copy_ids)
    await _no_zone_yet(op.site)
    provider.exists = False
    away = await _second_server_off(op)
    await op.make_zone()
    away.is_enabled = True
    await db_session.commit()
    await op.site.sweep()
    zone = await op.site.db.get(DNSZone, uuid.UUID(op.zone_id), populate_existing=True)
    assert zone is not None and (zone.agentless_create_error or "").startswith(away.name)

    await note_zones_seen_at_provider(db_session, away, [(zone, None, False)])
    await db_session.commit()
    await op.site.sweep()
    added = await op.add("www", "192.0.2.10")

    await db_session.refresh(zone)
    assert not zone.agentless_create_error, zone.agentless_create_error
    assert provider.at("www") == ["192.0.2.10"], added["provider_warning"]


async def test_a_delete_done_through_the_same_account_is_not_queued(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A zone made by hand afterwards would be what it finds."""
    op, provider = await _operator(client, db_session, monkeypatch, "cloudflare")
    monkeypatch.setattr(CloudflareDNSDriver, "provider_identity", lambda _self, _srv: "one")
    away = await _second_server_off(op)
    await op.delete_zone()
    provider.exists = True
    provider.add("handmade", "A", "192.0.2.99")
    await op.call("PUT", f"/servers/{away.id}", 200, json={"is_enabled": True})
    await op.site.sweep()

    assert provider.exists and provider.at("handmade") == ["192.0.2.99"]


@pytest.mark.parametrize("permanent", [True, False])
async def test_a_zone_deleted_while_it_is_being_created_is_not_left_there(
    rig: tuple[Operator, Zone], monkeypatch: pytest.MonkeyPatch, permanent: bool
) -> None:
    op, provider = rig
    await _no_zone_yet(op.site)
    provider.exists = False
    await op.enabled(False)
    await op.make_zone()
    await op.add("www", "192.0.2.10")
    cls = _CLASSES[op.site.server.driver]
    apply = cls.apply_zone_change
    created: list[str] = []

    async def slow(self: Any, server: Any, zone: Any, what: str, **kw: Any) -> bool:
        changed = await apply(self, server, zone, what, **kw)
        if what == "create" and not created:
            created.append(zone.name)
            query = "?permanent=true" if permanent else ""
            await op.call("DELETE", f"/zones/{op.zone_id}{query}", 204)
        return changed

    monkeypatch.setattr(cls, "apply_zone_change", slow)
    await op.enabled(True)
    await op.site.sweep()
    assert created

    if not permanent:  # it can be restored from the Trash, and goes with it
        assert provider.exists
        zone = await op.site.db.get(
            DNSZone,
            uuid.UUID(op.zone_id),
            populate_existing=True,
            execution_options={"include_deleted": True},
        )
        assert zone is not None
        assert zone.agentless_created_server_ids == [str(op.site.server.id)]
    else:
        assert not provider.exists


async def _leaves(op: Operator, how: str) -> None:
    """The server that has the zone is removed, or moved to another group."""
    server = op.site.server
    if how == "stays":
        return
    if how == "removed":
        await op.site.db.delete(server)
    else:
        server.group_id = (await _group(op.site.db)).id
        server.is_primary = False
    await op.site.db.commit()


@pytest.mark.parametrize("state", ["read", "not read", "in the trash"])
@pytest.mark.parametrize("how", ["removed", "moved", "stays"])
@pytest.mark.parametrize("driver", _TELL_IDS)
async def test_the_live_zone_stays_when_the_server_that_has_it_left_the_group(
    client: AsyncClient,
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    driver: str,
    how: str,
    state: str,
) -> None:
    """The other server, off until then, is still owed the delete of an earlier
    zone of the name. Two tokens of one account look like two accounts."""
    op, provider = await _operator(client, db_session, monkeypatch, driver)
    monkeypatch.setattr(
        _CLASSES[driver], "provider_identity", lambda _self, srv: f"account {srv.id}"
    )
    away = await _second_server_off(op)
    await op.delete_zone()
    await op.make_zone()
    await op.add("www", "192.0.2.20")
    if state != "not read":
        await op.site.sweep()
    if state == "in the trash":
        await op.call("DELETE", f"/zones/{op.zone_id}", 204)
    await _leaves(op, how)
    away.is_primary, away.is_enabled = how != "stays", True
    await db_session.commit()
    await op.site.sweep()

    assert provider.exists and provider.at("www") == ["192.0.2.20"]
    if state == "read":
        added = await op.add("mail", "192.0.2.30")
        assert provider.at("mail") == ["192.0.2.30"], added["provider_warning"]
        zone = await op.site.db.get(DNSZone, uuid.UUID(op.zone_id), populate_existing=True)
        assert zone is not None and not zone.agentless_create_error


async def test_the_old_zone_goes_while_a_newer_one_is_in_the_trash(
    rig: tuple[Operator, Zone],
) -> None:
    """The newer one never reached the server; restored, it is made there."""
    op, provider = rig
    await op.add("www", "192.0.2.10")
    await op.enabled(False)
    await op.delete_zone()
    await op.make_zone()
    await op.add("www", "192.0.2.20")
    await op.call("DELETE", f"/zones/{op.zone_id}", 204)
    await op.enabled(True)
    await op.site.sweep()
    assert not provider.exists

    answer = await op.client.post(
        f"/api/v1/admin/trash/dns_zone/{op.zone_id}/restore", headers=op.headers
    )
    assert answer.status_code == 200, answer.text
    await op.site.sweep()
    assert provider.exists
    await op.add("mail", "192.0.2.30")
    assert provider.at("mail") == ["192.0.2.30"]
    assert "192.0.2.10" not in provider.at("www")  # nothing of the old zone


async def test_the_old_zone_in_another_account_goes_when_the_other_server_left(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    op, first = await _operator(client, db_session, monkeypatch, "digitalocean")
    away = await _second_server_off(op)
    second = Zone()
    second.add("old", "A", "192.0.2.10")
    accounts = {op.site.server.id: first, away.id: second}

    async def apply_zone_change(_self: Any, server: Any, _zone: Any, what: str, **_kw: Any) -> bool:
        accounts[server.id].exists, accounts[server.id].rows = what == "create", []
        return True

    async def zone_copy_ids(_self: Any, server: Any, _name: str) -> frozenset[str]:
        return frozenset({str(server.id)}) if accounts[server.id].exists else frozenset()

    monkeypatch.setattr(DigitalOceanDNSDriver, "apply_zone_change", apply_zone_change)
    monkeypatch.setattr(DigitalOceanDNSDriver, "zone_copy_ids", zone_copy_ids)
    await op.delete_zone()
    await op.make_zone()
    await op.site.sweep()
    await _leaves(op, "removed")
    away.is_primary = away.is_enabled = True
    await db_session.commit()
    await op.site.sweep()

    assert first.exists
    assert second.exists and second.at("old") == []


@pytest.mark.parametrize("source", ["stays", "removed"])
@pytest.mark.parametrize("driver", _TELL_IDS)
async def test_a_zone_moved_to_a_server_that_is_off_is_known_by_its_ids(
    client: AsyncClient,
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    driver: str,
    source: str,
) -> None:
    """One token each, so nothing but the zone itself says it is one account."""
    op, provider = await _operator(client, db_session, monkeypatch, driver)
    monkeypatch.setattr(_CLASSES[driver], "provider_identity", lambda _self, _srv: None)
    www = await op.add("www", "192.0.2.10")
    target = await _group(db_session)
    twin = _twin(op.site.server, target.id)
    twin.is_enabled = False
    db_session.add(twin)
    await db_session.commit()
    await _move(op, target)
    assert provider.exists
    op.group = f"/api/v1/dns/groups/{target.id}"
    await op.edit(www, "192.0.2.20")
    if source == "removed":
        await op.site.sweep()
        await _leaves(op, "removed")
    twin.is_enabled = True
    await db_session.commit()
    await op.site.sweep()
    await op.add("mail", "192.0.2.30")

    assert provider.exists and provider.at("www") == ["192.0.2.20"]
    assert provider.at("mail") == ["192.0.2.30"]
    zone = await op.site.db.get(DNSZone, uuid.UUID(op.zone_id), populate_existing=True)
    assert zone is not None and not zone.agentless_create_error


@pytest.mark.parametrize("how", ["deleted", "in the trash", "moved"])
async def test_a_change_in_hand_of_a_refused_zone_leaves_the_one_that_is_there(
    rig: tuple[Operator, Zone], monkeypatch: pytest.MonkeyPatch, how: str
) -> None:
    """The refused zone goes while the retry has its record change in hand."""
    op, provider = rig
    db = op.site.db
    if how == "moved" and op.site.server.driver == "windows_dns":
        pytest.skip("the move reads the zone over WinRM first")
    await _refused(op, provider)
    target = await _group(db)
    await db.execute(
        update(DNSRecordOp)
        .where(DNSRecordOp.op.not_in(("zone_create", "zone_delete")))
        .values(state="pending", next_attempt_at=None)
    )
    await db.commit()
    dispatch = record_ops._dispatch_claimed
    taken: list[int] = []

    async def late(bind: Any, server: Any, rows: Any, **kw: Any) -> Any:
        if not taken:
            taken.append(len(rows))
            if how == "moved":
                await _move(op, target)
            else:
                query = "?permanent=true" if how == "deleted" else ""
                await op.call("DELETE", f"/zones/{op.zone_id}{query}", 204)
        return await dispatch(bind, server, rows, **kw)

    monkeypatch.setattr(record_ops, "_dispatch_claimed", late)
    await op.site.sweep()

    assert taken and taken[0] >= 1
    assert provider.exists and provider.at("www") == ["192.0.2.99"]


@pytest.mark.parametrize("how", ["removed", "moved"])
async def test_a_zone_goes_on_after_the_server_waited_for_is_gone(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, how: str
) -> None:
    op, provider = await _operator(client, db_session, monkeypatch, "digitalocean")
    await _no_zone_yet(op.site)
    provider.exists = False
    away = await _second_server_off(op)
    await op.make_zone()
    if how == "removed":
        await db_session.delete(away)
    else:
        away.group_id = (await _group(db_session)).id
        for row in await db_session.scalars(
            select(DNSRecordOp).where(DNSRecordOp.server_id == away.id)
        ):
            await db_session.delete(row)
    await db_session.commit()

    added = await op.add("www", "192.0.2.10")
    await op.site.sweep()

    assert provider.at("www") == ["192.0.2.10"], added["provider_warning"]
    zone = await op.site.db.get(DNSZone, uuid.UUID(op.zone_id), populate_existing=True)
    assert zone is not None
    assert zone.agentless_create_due_at is None and not zone.agentless_create_error


async def test_the_note_that_a_server_has_the_zone_is_kept_while_another_waits(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    op, provider = await _operator(client, db_session, monkeypatch, "digitalocean")
    await _no_zone_yet(op.site)
    provider.exists = False
    await _second_server_off(op)
    await op.make_zone()
    long_ago = datetime.now(UTC) - timedelta(days=400)
    await db_session.execute(update(DNSRecordOp).values(created_at=long_ago, updated_at=long_ago))
    await db_session.commit()

    await _sweep_with_session(db_session)
    assert await _zone_ops(op.site) == [("zone_create", "applied")]

    await db_session.execute(update(DNSZone).values(agentless_create_due_at=None))
    await db_session.commit()
    await _sweep_with_session(db_session)
    assert await _zone_ops(op.site) == []


@pytest.mark.parametrize("identity", ["one account", None])
@pytest.mark.parametrize("driver", ["cloudflare", "windows_dns"])
async def test_a_refused_zone_in_the_trash_does_not_make_the_copy_ours(
    client: AsyncClient,
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    driver: str,
    identity: str | None,
) -> None:
    op, provider = await _operator(client, db_session, monkeypatch, driver)
    monkeypatch.setattr(_CLASSES[driver], "provider_identity", lambda _self, _srv: identity)
    await _refused(op, provider)
    await op.call("DELETE", f"/zones/{op.zone_id}", 204)
    await op.enabled(False)
    await op.make_zone()
    await op.add("www", "192.0.2.10")
    await op.enabled(True)
    await op.site.sweep()

    assert provider.at("www") == ["192.0.2.99"]


async def test_a_refused_zone_of_another_group_does_not_make_the_copy_ours(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    op, provider = await _operator(client, db_session, monkeypatch, "cloudflare")
    await _refused(op, provider)
    group = await _group(db_session)
    twin = _twin(op.site.server, group.id)
    twin.is_enabled = False
    db_session.add(twin)
    zone = DNSZone(group_id=group.id, name=ZONE, zone_type="primary", kind="forward")
    db_session.add(zone)
    await db_session.flush()
    await agentless_held.queue_zone_create(db_session, zone, [twin])
    twin.is_enabled = True
    zone.agentless_create_due_at = datetime.now(UTC) - timedelta(minutes=1)
    await db_session.commit()
    await op.site.sweep()

    await db_session.refresh(zone)
    assert "already exists" in (zone.agentless_create_error or "")


async def test_moving_a_refused_zone_leaves_the_one_at_the_old_server(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    op, provider = await _operator(client, db_session, monkeypatch, "cloudflare")
    monkeypatch.setattr(
        _CLASSES["cloudflare"], "provider_identity", lambda _self, srv: f"account {srv.id}"
    )
    await _refused(op, provider)
    target = await _group(db_session)
    await db_session.commit()
    await _move(op, target)
    await op.site.sweep()

    assert provider.exists and provider.at("www") == ["192.0.2.99"]


async def test_a_zone_moved_to_a_server_that_is_off_finds_its_own_copy(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    op, provider = await _operator(client, db_session, monkeypatch, "cloudflare")
    await op.add("www", "192.0.2.10")
    target = await _group(db_session)
    twin = _twin(op.site.server, target.id)
    twin.is_enabled = False
    db_session.add(twin)
    await db_session.commit()
    provider.writes = 0
    await _move(op, target)
    assert provider.exists and provider.writes == 0
    twin.is_enabled = True
    zone = await db_session.get(DNSZone, uuid.UUID(op.zone_id), populate_existing=True)
    assert zone is not None
    zone.agentless_create_due_at = datetime.now(UTC) - timedelta(minutes=1)
    await db_session.commit()
    await op.site.sweep()

    await db_session.refresh(zone)
    assert zone.agentless_create_due_at is None and not zone.agentless_create_error
    assert provider.exists and provider.at("www") == ["192.0.2.10"]


async def test_a_zone_moved_away_from_a_server_that_is_off_is_not_deleted_later(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Both servers use one account, so the copy the old one had is the live one."""
    op, provider = await _operator(client, db_session, monkeypatch, "cloudflare")
    await op.add("www", "192.0.2.10")
    old = op.site.server.id
    target = await _group(db_session)
    db_session.add(_twin(op.site.server, target.id))
    await db_session.commit()
    await op.enabled(False)
    await _move(op, target)
    await op.call("PUT", f"/servers/{old}", 200, json={"is_enabled": True})
    await op.site.sweep()

    assert provider.exists and provider.at("www") == ["192.0.2.10"]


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
