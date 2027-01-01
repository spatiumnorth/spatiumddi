"""In-memory stand-ins for the hosted DNS providers (#7080 / #7081 / #7114).

One :class:`World` per provider holds its zones; the real drivers run against
it through their one client seam. A second zone of one name is refused, as the
providers refuse it (Google, which allows it, keeps a list).
"""

from __future__ import annotations

import json
import uuid
from types import SimpleNamespace
from typing import Any

import httpx
import pytest

from app.drivers.dns import get_driver

HTTP_DRIVERS = ("cloudflare", "digitalocean", "linode", "vultr", "hetzner")
ALL_DRIVERS = (*HTTP_DRIVERS, "azure_dns", "google_dns")

CREDS: dict[str, dict[str, str]] = {
    "cloudflare": {"api_token": "t"},
    "digitalocean": {"api_token": "t"},
    "linode": {"api_token": "t"},
    "vultr": {"api_token": "t"},
    "hetzner": {"api_token": "t"},
    "azure_dns": {
        "tenant_id": "t",
        "client_id": "c",
        "client_secret": "s",
        "subscription_id": "sub",
        "resource_group": "rg",
    },
    "google_dns": {"project_id": "p", "service_account_json": "{}"},
}

#: What a live zone holds: ``(name, type, value, priority)``.
LIVE = [("www", "A", "192.0.2.80", None), ("@", "MX", "mail.example.net.", 10)]


def fq(name: str, zone: str) -> str:
    zone = zone.rstrip(".")
    return zone if name in ("@", "") else f"{name}.{zone}"


class World:
    """One provider account: ``zones`` maps a bare name to its records."""

    def __init__(self, driver: str) -> None:
        self.driver = driver
        self.zones: dict[str, list[dict[str, Any]]] = {}

    def add_zone(self, name: str, records: list[tuple[str, str, str, int | None]] = []) -> None:
        bare = name.rstrip(".")
        self.zones[bare] = []
        for rec in records:
            self.add(bare, *rec)

    def add(self, zone: str, name: str, rtype: str, value: str, prio: int | None = None) -> None:
        self.zones[zone.rstrip(".")].append(
            {"id": uuid.uuid4().hex, "name": name, "type": rtype, "value": value, "prio": prio}
        )

    def names(self, zone: str) -> set[tuple[str, str, str]]:
        return {(r["name"], r["type"], r["value"]) for r in self.zones[zone.rstrip(".")]}

    # ── HTTP ────────────────────────────────────────────────────────────
    def handle(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        for prefix in ("/client/v4", "/v2", "/v4", "/v1"):
            path = path.removeprefix(prefix)
        parts = [p for p in path.split("/") if p]
        body = json.loads(request.content) if request.content else {}
        return getattr(self, "_" + self.driver)(request, parts, body)

    def _new(self, name: str) -> bool:
        if name.rstrip(".") in self.zones:
            return False
        self.zones[name.rstrip(".")] = []
        return True

    def _cloudflare(
        self, req: httpx.Request, parts: list[str], body: dict[str, Any]
    ) -> httpx.Response:
        def ok(result: Any) -> httpx.Response:
            return httpx.Response(200, json={"success": True, "result": result})

        if parts == ["zones"] and req.method == "GET":
            name = req.url.params.get("name")
            return ok([{"id": n, "name": n} for n in self.zones if name in (None, n)])
        if parts == ["zones"]:
            if not self._new(body["name"]):
                return httpx.Response(
                    400,
                    json={"success": False, "errors": [{"code": 1061, "message": "exists"}]},
                )
            return ok({"id": body["name"]})
        zone = parts[1]
        if len(parts) == 2 and req.method == "DELETE":
            del self.zones[zone]
            return ok({"id": zone})
        if req.method == "GET":
            name, rtype = req.url.params.get("name"), req.url.params.get("type")
            return ok(
                [
                    {
                        "id": r["id"],
                        "type": r["type"],
                        "name": fq(r["name"], zone),
                        "content": r["value"].rstrip("."),
                        "priority": r["prio"],
                        "ttl": 1,
                    }
                    for r in self.zones[zone]
                    if name in (None, fq(r["name"], zone)) and rtype in (None, r["type"])
                ]
            )
        if req.method == "POST":
            label = body["name"].removesuffix(zone).rstrip(".") or "@"
            self.add(zone, label, body["type"], body["content"], body.get("priority"))
            return ok({})
        if req.method == "DELETE":
            self.zones[zone] = [r for r in self.zones[zone] if r["id"] != parts[3]]
            return ok({})
        for r in self.zones[zone]:
            if r["id"] == parts[3]:
                r["value"] = body["content"]
        return ok({})

    def _digitalocean(
        self, req: httpx.Request, parts: list[str], body: dict[str, Any]
    ) -> httpx.Response:
        missing = httpx.Response(404, json={"id": "not_found", "message": "not found"})
        if parts == ["domains"] and req.method == "GET":
            return httpx.Response(200, json={"domains": [{"name": n} for n in self.zones]})
        if parts == ["domains"]:
            if not self._new(body["name"]):
                return httpx.Response(422, json={"message": "the domain already exists"})
            return httpx.Response(201, json={})
        zone = parts[1]
        if zone not in self.zones:
            return missing
        if len(parts) == 2:
            if req.method == "DELETE":
                del self.zones[zone]
                return httpx.Response(204)
            return httpx.Response(200, json={"domain": {"name": zone}})
        return self._records(req, parts, body, zone, "domain_records", "data")

    def _linode(self, req: httpx.Request, parts: list[str], body: dict[str, Any]) -> httpx.Response:
        ids = {str(100 + i): n for i, n in enumerate(sorted(self.zones))}
        if parts == ["domains"] and req.method == "GET":
            wanted = json.loads(req.headers.get("X-Filter", "{}")).get("domain")
            data = [{"id": int(i), "domain": n} for i, n in ids.items() if wanted in (None, n)]
            return httpx.Response(200, json={"data": data, "pages": 1})
        if parts == ["domains"]:
            if not self._new(body["domain"]):
                return httpx.Response(400, json={"errors": [{"reason": "DNS zone already exists"}]})
            return httpx.Response(200, json={})
        zone = ids[parts[1]]
        if len(parts) == 2:
            del self.zones[zone]
            return httpx.Response(200, json={})
        return self._records(req, parts, body, zone, "data", "target")

    def _vultr(self, req: httpx.Request, parts: list[str], body: dict[str, Any]) -> httpx.Response:
        if parts == ["domains"] and req.method == "GET":
            return httpx.Response(200, json={"domains": [{"domain": n} for n in self.zones]})
        if parts == ["domains"]:
            if not self._new(body["domain"]):
                return httpx.Response(400, json={"error": "Domain already exists"})
            return httpx.Response(200, json={})
        zone = parts[1]
        if zone not in self.zones:
            return httpx.Response(404, json={"error": "Not found"})
        if len(parts) == 2:
            if req.method == "DELETE":
                del self.zones[zone]
                return httpx.Response(204)
            return httpx.Response(200, json={"domain": {"domain": zone}})
        return self._records(req, parts, body, zone, "records", "data")

    def _records(
        self,
        req: httpx.Request,
        parts: list[str],
        body: dict[str, Any],
        zone: str,
        key: str,
        field: str,
    ) -> httpx.Response:
        """Record calls of the three providers that keep one row per value."""

        def stored(name: str) -> str:
            return "" if self.driver != "digitalocean" and name == "@" else name

        if req.method == "GET":
            return httpx.Response(
                200,
                json={
                    key: [
                        {
                            "id": r["id"],
                            "type": r["type"],
                            "name": stored(r["name"]),
                            field: r["value"],
                            "priority": r["prio"],
                            "ttl": None,
                        }
                        for r in self.zones[zone]
                    ],
                    "pages": 1,
                    "meta": {},
                },
            )
        if req.method == "POST":
            self.add(zone, body["name"] or "@", body["type"], body[field], body.get("priority"))
            return httpx.Response(201, json={})
        rid = parts[-1]
        if req.method == "DELETE":
            self.zones[zone] = [r for r in self.zones[zone] if r["id"] != rid]
            return httpx.Response(204)
        for r in self.zones[zone]:
            if r["id"] == rid:
                r["value"] = body.get(field, r["value"])
        return httpx.Response(200, json={})

    def _hetzner(
        self, req: httpx.Request, parts: list[str], body: dict[str, Any]
    ) -> httpx.Response:
        done = httpx.Response(201, json={"action": {"id": 1, "status": "success"}})
        if parts == ["zones"]:
            if req.method == "GET":
                rows = [{"id": z, "name": z} for z in self.zones]
                return httpx.Response(200, json={"zones": rows, "meta": {}})
            if not self._new(body["name"]):
                return httpx.Response(
                    409, json={"error": {"code": "uniqueness_error", "message": "exists"}}
                )
            return done
        zone = parts[1]
        if zone not in self.zones:
            return httpx.Response(404, json={"error": {"code": "not_found"}})
        if len(parts) == 2:
            if req.method == "DELETE":
                del self.zones[zone]
                return done
            return httpx.Response(200, json={"zone": {"name": zone}})
        rrsets: dict[tuple[str, str], list[dict[str, str]]] = {}
        for r in self.zones[zone]:
            value = r["value"] if r["prio"] is None else f"{r['prio']} {r['value']}"
            rrsets.setdefault((r["name"], r["type"]), []).append({"value": value})
        rows = [{"name": n, "type": t, "records": v} for (n, t), v in rrsets.items()]
        return httpx.Response(200, json={"rrsets": rows, "meta": {}})


# ── Azure ───────────────────────────────────────────────────────────────


class AzureError(Exception):
    def __init__(self, status_code: int) -> None:
        super().__init__(f"HTTP {status_code}")
        self.status_code = status_code


class FakeAzure:
    def __init__(self, world: World) -> None:
        self.world = world
        self.zones = SimpleNamespace(
            create_or_update=self._create,
            begin_delete=self._delete,
            delete=self._delete,
            list_by_resource_group=lambda rg: [SimpleNamespace(name=n) for n in world.zones],
        )
        self.record_sets = SimpleNamespace(list_by_dns_zone=self._list)

    def _create(self, rg: str, name: str, body: Any, if_none_match: str | None = None) -> None:
        if not self.world._new(name):
            raise AzureError(412)

    def _delete(self, rg: str, name: str) -> Any:
        if self.world.zones.pop(name, None) is None:
            raise AzureError(404)
        return SimpleNamespace(result=lambda: None)

    def _list(self, rg: str, name: str) -> list[Any]:
        if name not in self.world.zones:
            raise AzureError(404)
        out = [SimpleNamespace(name="@", type="Microsoft.Network/dnszones/SOA")]
        for r in self.world.zones[name]:
            rs = SimpleNamespace(
                name=r["name"], type=f"Microsoft.Network/dnszones/{r['type']}", ttl=3600
            )
            if r["type"] == "A" and r["value"] != "alias":
                rs.a_records = [SimpleNamespace(ipv4_address=r["value"])]
            elif r["type"] == "MX":
                rs.mx_records = [SimpleNamespace(exchange=r["value"], preference=r["prio"])]
            out.append(rs)
        return out


# ── Google ──────────────────────────────────────────────────────────────


class FakeManagedZone:
    def __init__(self, cloud: FakeGoogle, name: str, dns_name: str, **props: Any) -> None:
        self.cloud = cloud
        self.name = name
        self.dns_name = dns_name
        self._properties = props
        self.rrsets: list[Any] = []

    def record(self, name: str, rtype: str, *values: str) -> FakeManagedZone:
        owner = self.dns_name if name == "@" else f"{name}.{self.dns_name}"
        self.rrsets.append(
            SimpleNamespace(name=owner, record_type=rtype, ttl=300, rrdatas=list(values))
        )
        return self

    def values(self) -> set[tuple[str, str, str]]:
        return {(r.name, r.record_type, v) for r in self.rrsets for v in r.rrdatas}

    def create(self) -> None:
        if any(z.name == self.name for z in self.cloud.zones):
            from google.api_core.exceptions import Conflict

            raise Conflict("already exists")
        self.cloud.zones.append(self)

    def delete(self) -> None:
        self.cloud.zones.remove(self)

    def list_resource_record_sets(self) -> list[Any]:
        return list(self.rrsets)

    def resource_record_set(self, name: str, rtype: str, ttl: int, values: list[str]) -> Any:
        return SimpleNamespace(name=name, record_type=rtype, ttl=ttl, rrdatas=list(values))

    def changes(self) -> Any:
        zone = self
        added: list[Any] = []
        deleted: list[Any] = []

        def create() -> None:
            if "forwardingConfig" in zone._properties:
                from google.api_core.exceptions import BadRequest

                raise BadRequest("records cannot be added to a forwarding zone")
            gone = {(r.name, r.record_type) for r in deleted}
            zone.rrsets = [r for r in zone.rrsets if (r.name, r.record_type) not in gone]
            zone.rrsets.extend(added)

        return SimpleNamespace(
            add_record_set=added.append,
            delete_record_set=deleted.append,
            create=create,
            reload=lambda: None,
            status="done",
        )


class FakeGoogle:
    def __init__(self) -> None:
        self.zones: list[FakeManagedZone] = []

    def add_zone(self, name: str, dns_name: str, **props: Any) -> FakeManagedZone:
        zone = FakeManagedZone(self, name, dns_name, **props)
        self.zones.append(zone)
        return zone

    def list_zones(self) -> list[FakeManagedZone]:
        return list(self.zones)

    def zone(self, name: str, dns_name: str) -> FakeManagedZone:
        return FakeManagedZone(self, name, dns_name)


def install(monkeypatch: pytest.MonkeyPatch, driver: str) -> Any:
    """Point ``driver`` at a fresh stand-in and return it."""
    drv = get_driver(driver)
    if driver == "google_dns":
        cloud = FakeGoogle()
        monkeypatch.setattr(type(drv), "_client", lambda self, creds: cloud)
        return cloud
    world = World(driver)
    if driver == "azure_dns":
        monkeypatch.setattr(type(drv), "_client", lambda self, creds: FakeAzure(world))
    else:
        monkeypatch.setattr(
            type(drv),
            "_client",
            lambda self, token: httpx.AsyncClient(
                base_url="https://provider.invalid", transport=httpx.MockTransport(world.handle)
            ),
        )
    return world
