"""Route 53, Google Cloud DNS, Azure DNS and Hetzner stand-ins for TXT (#7076,
#7307).

Each takes a TXT write as the provider's documents say, and :meth:`served`
gives what a resolver would get: the character-strings of each record. They
read presentation form with a reader of their own, not the product's.

* Route 53 refuses a value that is not quoted strings of at most 255 bytes,
  with anything outside printable ASCII as a three-digit octal code.
* Cloud DNS reads rdata as RFC 1035: unquoted text is cut at every blank.
* Azure DNS serves each string as given, and refuses one over 255 bytes.
"""

from __future__ import annotations

import json
import re
from types import SimpleNamespace
from typing import Any

import httpx
import pytest

from app.drivers.dns import get_driver

_QUOTED = re.compile(r'"((?:[^"\\]|\\.)*)"')
_TOKEN = re.compile(r'"(?:[^"\\]|\\.)*"|(?:[^\s"\\]|\\.)+')


class Refused(Exception):
    def __init__(self, message: str, status_code: int = 400) -> None:
        super().__init__(message)
        self.status_code = status_code


def _unescape(text: str, base: int) -> bytes:
    out = bytearray()
    for part in re.split(r"(\\[0-9]{3}|\\.)", text):
        if re.fullmatch(r"\\[0-9]{3}", part):
            out.append(int(part[1:], base))
        elif part.startswith("\\"):
            out += part[1:].encode()
        else:
            out += part.encode()
    return bytes(out)


def zone_file_strings(rdata: str, base: int = 10) -> tuple[bytes, ...]:
    return tuple(
        _unescape(t[1:-1] if t.startswith('"') else t, base) for t in _TOKEN.findall(rdata)
    ) or (b"",)


def _fits(strings: tuple[bytes, ...]) -> None:
    if any(len(s) > 255 for s in strings):
        raise Refused("InvalidCharacterString: a string is longer than 255 characters")


# ── Route 53 ────────────────────────────────────────────────────────────


class Route53:
    def __init__(self, zone: str) -> None:
        self.zone = zone.rstrip(".") + "."
        self.gone = False
        self.rrsets: dict[tuple[str, str], dict[str, Any]] = {}
        self.writes = 0

    def put(self, name: str, *values: str, rtype: str = "TXT") -> None:
        """A record set as it is held, however it got there."""
        fqdn = self.zone if name == "@" else f"{name}.{self.zone}"
        self.rrsets[(fqdn, rtype)] = {
            "Name": fqdn,
            "Type": rtype,
            "TTL": 300,
            "ResourceRecords": [{"Value": v} for v in values],
        }

    def served(self, name: str = "@") -> list[tuple[bytes, ...]]:
        fqdn = self.zone if name == "@" else f"{name}.{self.zone}"
        rrset = self.rrsets.get((fqdn, "TXT"))
        values = [r["Value"] for r in rrset["ResourceRecords"]] if rrset else []
        return sorted(zone_file_strings(v, 8) for v in values)

    def list_hosted_zones_by_name(self, **kwargs: Any) -> dict[str, Any]:
        zones = [] if self.gone else [{"Id": "/hostedzone/Z1", "Name": self.zone}]
        return {"HostedZones": zones}

    def list_resource_record_sets(self, **kwargs: Any) -> dict[str, Any]:
        start = (kwargs.get("StartRecordName", ""), kwargs.get("StartRecordType", ""))
        keys = [k for k in sorted(self.rrsets) if k >= start]
        keys = keys[: int(kwargs.get("MaxItems", "300"))]
        return {"ResourceRecordSets": [self.rrsets[k] for k in keys], "IsTruncated": False}

    def change_resource_record_sets(self, **kwargs: Any) -> None:
        for change in kwargs["ChangeBatch"]["Changes"]:
            rrset = change["ResourceRecordSet"]
            key = (rrset["Name"], rrset["Type"])
            if change["Action"] == "DELETE":
                if self.rrsets.get(key) != rrset:
                    raise Refused("InvalidChangeBatch: values do not match")
                del self.rrsets[key]
                continue
            for record in rrset["ResourceRecords"]:
                value = record["Value"]
                if rrset["Type"] != "TXT":
                    continue
                if not value.isascii() or not value.isprintable():
                    raise Refused("InvalidCharacterString: use a three-digit octal code")
                if _QUOTED.sub("", value).strip() or not _QUOTED.search(value):
                    raise Refused(
                        "InvalidCharacterString (Value should be enclosed in quotation marks)"
                    )
                _fits(zone_file_strings(value, 8))
            self.rrsets[key] = rrset
        self.writes += 1

    def delete_hosted_zone(self, **kwargs: Any) -> None:
        if self.rrsets:
            raise Refused("HostedZoneNotEmpty")
        self.gone = True


# ── Google Cloud DNS ────────────────────────────────────────────────────


class Google:
    """One public managed zone. It is its own client and its own zone."""

    name = "example-com"
    _properties: dict[str, Any] = {}

    def __init__(self, zone: str) -> None:
        self.dns_name = zone.rstrip(".") + "."
        self.gone = False
        self.rrsets: list[Any] = []
        self.writes = 0

    def put(self, name: str, *values: str, rtype: str = "TXT") -> None:
        fqdn = self.dns_name if name == "@" else f"{name}.{self.dns_name}"
        self.rrsets.append(self.resource_record_set(fqdn, rtype, 300, list(values)))

    def served(self, name: str = "@") -> list[tuple[bytes, ...]]:
        fqdn = self.dns_name if name == "@" else f"{name}.{self.dns_name}"
        return sorted(
            zone_file_strings(v)
            for r in self.rrsets
            if r.name == fqdn and r.record_type == "TXT"
            for v in r.rrdatas
        )

    def list_zones(self) -> list[Any]:
        return [] if self.gone else [self]

    def list_resource_record_sets(self) -> list[Any]:
        return list(self.rrsets)

    def resource_record_set(self, name: str, rtype: str, ttl: int, values: list[str]) -> Any:
        return SimpleNamespace(name=name, record_type=rtype, ttl=ttl, rrdatas=list(values))

    def changes(self) -> Any:
        added: list[Any] = []
        deleted: list[Any] = []

        def create() -> None:
            for rrset in added:
                if rrset.record_type == "TXT":
                    for value in rrset.rrdatas:
                        _fits(zone_file_strings(value))
            for rrset in deleted:
                if rrset not in self.rrsets:
                    raise Refused("the record set to delete does not match")
                self.rrsets.remove(rrset)
            self.rrsets.extend(added)
            self.writes += 1

        return SimpleNamespace(
            add_record_set=added.append,
            delete_record_set=deleted.append,
            create=create,
            reload=lambda: None,
            status="done",
        )

    def delete(self) -> None:
        if self.rrsets:
            raise Refused("containerNotEmpty")
        self.gone = True


# ── Azure DNS ───────────────────────────────────────────────────────────


class Azure:
    def __init__(self, zone: str) -> None:
        self.zone = zone.rstrip(".")
        self.gone = False
        #: name -> the list of strings of each record
        self.txt: dict[str, list[list[str]]] = {}
        self.writes = 0
        self.zones = SimpleNamespace(begin_delete=self._delete_zone)
        self.record_sets = SimpleNamespace(
            get=self._get,
            create_or_update=self._put,
            delete=self._delete,
            list_by_dns_zone=self._list,
        )

    def put(self, name: str, *records: list[str]) -> None:
        self.txt[name] = [list(r) for r in records]

    def served(self, name: str = "@") -> list[tuple[bytes, ...]]:
        return sorted(tuple(s.encode() for s in r) for r in self.txt.get(name, []))

    def _set(self, name: str) -> Any:
        return SimpleNamespace(
            name=name,
            type="Microsoft.Network/dnszones/TXT",
            ttl=300,
            txt_records=[SimpleNamespace(value=list(r)) for r in self.txt[name]],
        )

    def _get(self, rg: str, zone: str, name: str, rtype: str) -> Any:
        if rtype != "TXT" or name not in self.txt:
            return None
        return self._set(name)

    def _put(self, rg: str, zone: str, name: str, rtype: str, params: Any) -> None:
        records = [entry["value"] for entry in params["txt_records"]]
        for record in records:
            _fits(tuple(s.encode() for s in record))
        self.put(name, *records)
        self.writes += 1

    def _delete(self, rg: str, zone: str, name: str, rtype: str) -> None:
        del self.txt[name]
        self.writes += 1

    def _list(self, rg: str, zone: str) -> list[Any]:
        return [self._set(name) for name in self.txt]

    def _delete_zone(self, rg: str, zone: str) -> Any:
        self.gone = True
        return SimpleNamespace(result=lambda: None)


# ── Hetzner ─────────────────────────────────────────────────────────────


class Hetzner:
    """One zone of the Cloud API: record sets of presentation-format values,
    each held exactly as it was sent."""

    def __init__(self, zone: str) -> None:
        self.zone = zone.rstrip(".")
        #: (name, type) -> values
        self.rrsets: dict[tuple[str, str], list[str]] = {}
        self.writes = 0

    def put(self, name: str, *values: str, rtype: str = "TXT") -> None:
        self.rrsets[(name, rtype)] = list(values)

    def served(self, name: str = "@") -> list[tuple[bytes, ...]]:
        return sorted(zone_file_strings(v) for v in self.rrsets.get((name, "TXT"), []))

    def _rrset(self, key: tuple[str, str]) -> dict[str, Any]:
        records = [{"value": v} for v in self.rrsets[key]]
        return {"name": key[0], "type": key[1], "ttl": 300, "records": records}

    def handle(self, request: httpx.Request) -> httpx.Response:
        parts = request.url.path.removeprefix("/v1").strip("/").split("/")
        body = json.loads(request.content) if request.content else {}
        done = httpx.Response(201, json={"action": {"id": 1, "status": "success"}})
        if request.method == "GET" and len(parts) == 3:
            rrsets = [self._rrset(k) for k in self.rrsets]
            return httpx.Response(200, json={"rrsets": rrsets, "meta": {}})
        if len(parts) == 3:  # a new record set
            self.rrsets[(body["name"], body["type"])] = [r["value"] for r in body["records"]]
            self.writes += 1
            return done
        key = (parts[3], parts[4])
        if request.method == "GET":
            if key not in self.rrsets:
                return httpx.Response(404, json={"error": {"code": "not_found"}})
            return httpx.Response(200, json={"rrset": self._rrset(key)})
        self.writes += 1
        if request.method == "DELETE":
            del self.rrsets[key]
            return done
        values = [r["value"] for r in body.get("records", [])]
        action = parts[-1]
        if action == "set_records":
            self.rrsets[key] = values
        elif action == "add_records":
            self.rrsets[key] += values
        elif action == "remove_records":
            self.rrsets[key] = [v for v in self.rrsets[key] if v not in values]
        return done


STAND_INS = {"route53": Route53, "google_dns": Google, "azure_dns": Azure, "hetzner": Hetzner}


def install(monkeypatch: pytest.MonkeyPatch, driver: str, zone: str = "example.com.") -> Any:
    world = STAND_INS[driver](zone)
    if isinstance(world, Hetzner):
        client = lambda self, token: httpx.AsyncClient(  # noqa: E731
            base_url="https://provider.invalid/v1", transport=httpx.MockTransport(world.handle)
        )
    else:
        client = lambda self, creds: world  # noqa: E731
    monkeypatch.setattr(type(get_driver(driver)), "_client", client)
    return world
