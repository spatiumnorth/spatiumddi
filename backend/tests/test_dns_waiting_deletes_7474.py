"""#7474 — two or more deletes of one name that waited remove their values and
nothing else: a value made at the provider stays.

The real drivers run against in-memory providers. Records are deleted through
the REST API, as an operator does it.
"""

from __future__ import annotations

import uuid
from types import SimpleNamespace
from typing import Any
from urllib.parse import unquote

import httpx
import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.crypto import encrypt_dict
from app.core.security import create_access_token, hash_password
from app.drivers.dns import get_driver
from app.models.auth import User
from tests import dns_hosted_txt_stand_ins as txt
from tests.dns_hosted_stand_ins import CREDS, World
from tests.test_dns_agentless_delayed_change_7083 import ZONE, _site
from tests.test_dns_agentless_server_off_7084 import Operator

#: The drivers that keep a set or a row per value, and those that change one
#: record set by what is live.
DRIVERS = (
    "cloudflare",
    "digitalocean",
    "linode",
    "vultr",
    "hetzner",
    "route53",
    "google_dns",
    "azure_dns",
)
NAME = "w3"
HAND = "198.51.100.21"


class _World(World):
    """The shared stand-in, with Hetzner's record writes."""

    def _hetzner(
        self, req: httpx.Request, parts: list[str], body: dict[str, Any]
    ) -> httpx.Response:
        if parts[2:3] != ["rrsets"]:
            return super()._hetzner(req, parts, body)
        zone = parts[1]
        done = httpx.Response(201, json={"action": {"id": 1, "status": "success"}})
        if len(parts) == 3:
            for record in body["records"]:
                self.add(zone, body["name"], body["type"], record["value"])
            return done
        name, rtype = unquote(parts[3]), parts[4]
        rows = [r for r in self.zones[zone] if (r["name"], r["type"]) == (name, rtype)]
        sent = [r["value"] for r in body.get("records") or []]
        action = parts[6] if len(parts) > 6 else None
        if req.method == "GET":
            if not rows:
                return httpx.Response(404, json={"error": {"code": "not_found"}})
            records = [{"value": r["value"]} for r in rows]
            return httpx.Response(200, json={"rrset": {"records": records, "ttl": 300}})
        if req.method == "DELETE" or action == "set_records":
            self.zones[zone] = [r for r in self.zones[zone] if r not in rows]
        if action == "remove_records":
            self.zones[zone] = [
                r for r in self.zones[zone] if r not in rows or r["value"] not in sent
            ]
        if action in ("set_records", "add_records"):
            for value in sent:
                self.add(zone, name, rtype, value)
        return done


class _Azure(txt.Azure):
    """The same for A records."""

    def __init__(self, zone: str) -> None:
        super().__init__(zone)
        self.a: dict[str, list[str]] = {}
        self.record_sets = SimpleNamespace(
            get=self._get, create_or_update=self._put, delete=self._delete
        )

    def _get(self, rg: str, zone: str, name: str, rtype: str) -> Any:
        if name not in self.a:
            return None
        records = [SimpleNamespace(ipv4_address=v) for v in self.a[name]]
        return SimpleNamespace(name=name, ttl=300, a_records=records)

    def _put(self, rg: str, zone: str, name: str, rtype: str, params: Any) -> None:
        self.a[name] = [r["ipv4_address"] for r in params["a_records"]]

    def _delete(self, rg: str, zone: str, name: str, rtype: str) -> None:
        self.a.pop(name, None)


class Provider:
    def __init__(self, monkeypatch: pytest.MonkeyPatch, driver: str) -> None:
        self.driver = driver
        if driver == "route53":
            self.world: Any = txt.Route53(ZONE)
        elif driver == "google_dns":
            self.world = txt.Google(ZONE)
        elif driver == "azure_dns":
            self.world = _Azure(ZONE)
        else:
            self.world = _World(driver)
            self.world.add_zone(ZONE)
        cls = type(get_driver(driver))
        if isinstance(self.world, _World):
            handle = self.world.handle
            monkeypatch.setattr(
                cls,
                "_client",
                lambda _s, _t: httpx.AsyncClient(
                    base_url="https://provider.invalid", transport=httpx.MockTransport(handle)
                ),
            )
        else:
            monkeypatch.setattr(cls, "_client", lambda _s, _c: self.world)

    def values(self) -> list[str]:
        if self.driver == "route53":
            rrset = self.world.rrsets.get((f"{NAME}.{ZONE}", "A"))
            return sorted(r["Value"] for r in rrset["ResourceRecords"]) if rrset else []
        if self.driver == "google_dns":
            return sorted(v for r in self.world.rrsets for v in r.rrdatas if r.record_type == "A")
        if self.driver == "azure_dns":
            return sorted(self.world.a.get(NAME, []))
        return sorted(r["value"] for r in self.world.zones[ZONE.rstrip(".")] if r["name"] == NAME)

    def by_hand(self, value: str) -> None:
        """Added, or taken away, in the provider's console."""
        values = sorted(set(self.values()) ^ {value})
        if self.driver == "route53":
            self.world.put(NAME, *values, rtype="A")
        elif self.driver == "google_dns":
            self.world.rrsets.clear()
            self.world.put(NAME, *values, rtype="A")
        elif self.driver == "azure_dns":
            self.world.a[NAME] = values
        elif value in self.values():
            bare = ZONE.rstrip(".")
            self.world.zones[bare] = [r for r in self.world.zones[bare] if r["value"] != value]
        else:
            self.world.add(ZONE, NAME, "A", value)


class Rig:
    def __init__(self, op: Operator, provider: Provider) -> None:
        self.op, self.provider = op, provider

    async def add(self, *hosts: int) -> dict[int, Any]:
        return {h: await self.op.add(NAME, f"192.0.2.{h}") for h in hosts}

    async def hold(self, how: str) -> None:
        if how == "off":
            await self.op.enabled(False)
        else:
            path = f"/servers/{self.op.site.server.id}/pause"
            await self.op.call("POST", path, 200, json={})

    async def release(self, how: str) -> None:
        if how == "off":
            await self.op.enabled(True)
        else:
            await self.op.call("POST", f"/servers/{self.op.site.server.id}/resume", 200)
        await self.op.site.sweep()
        states = {o.state for o in await self.op.site.ops()}
        assert states <= {"applied", "superseded"}, [
            (o.op, o.state, o.last_error) for o in await self.op.site.ops()
        ]


@pytest.fixture(params=DRIVERS)
async def rig(
    request: pytest.FixtureRequest,
    client: AsyncClient,
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
) -> Rig:
    driver = request.param
    provider = Provider(monkeypatch, driver)
    site = await _site(db_session, driver)
    creds = CREDS.get(driver, {"access_key_id": "a", "secret_access_key": "s"})
    site.server.credentials_encrypted = encrypt_dict(creds)
    user = User(
        username=f"u-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.test",
        display_name="Admin",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    db_session.add(user)
    await db_session.commit()
    headers = {"Authorization": f"Bearer {create_access_token(str(user.id))}"}
    return Rig(Operator(client, site, headers), provider)


@pytest.mark.parametrize("how", ["paused", "off"])
async def test_two_of_three_deleted_leave_the_value_made_by_hand(rig: Rig, how: str) -> None:
    records = await rig.add(21, 22, 23)
    rig.provider.by_hand(HAND)
    await rig.hold(how)
    await rig.op.delete(records[21])
    await rig.op.delete(records[22])

    await rig.release(how)

    assert rig.provider.values() == ["192.0.2.23", HAND]


async def test_a_value_already_gone_at_the_provider_is_no_error(rig: Rig) -> None:
    records = await rig.add(21, 22, 23)
    rig.provider.by_hand(HAND)
    rig.provider.by_hand("192.0.2.21")  # removed there
    await rig.hold("paused")
    await rig.op.delete(records[21])
    await rig.op.delete(records[22])

    await rig.release("paused")

    assert rig.provider.values() == ["192.0.2.23", HAND]


async def test_an_add_beside_the_deletes_still_writes_what_is_listed(rig: Rig) -> None:
    """An add takes the other values away where the provider keeps them per
    name (Cloudflare, DigitalOcean, Linode, Vultr, Hetzner), as documented."""
    records = await rig.add(21, 22, 23)
    rig.provider.by_hand(HAND)
    await rig.hold("paused")
    await rig.op.delete(records[21])
    await rig.add(24)
    await rig.op.delete(records[22])

    await rig.release("paused")

    ours = ["192.0.2.23", "192.0.2.24"]
    per_set = rig.provider.driver in ("route53", "google_dns", "azure_dns")
    assert rig.provider.values() == (sorted([*ours, HAND]) if per_set else ours)
