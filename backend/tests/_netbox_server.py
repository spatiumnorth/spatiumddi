"""A small NetBox for the importer's tests: its lists, its paging, its filters.

It answers over ``httpx.MockTransport``, so the importer's own client runs in
the test too. As NetBox does (read in its source, 3.0.0 to 4.7.8):

* a list ignores a filter it does not know. ``within_include`` is one of the
  prefixes only, ``parent`` one of the IP addresses only (of the IP ranges too
  since 3.7), and before 3.3 only the last ``parent`` of a request counts;
* a value that is none of a filter's choices is refused with a 400 that names
  the filter: a ``status`` that the list does not have, the id of no VRF;
* ``null`` stands for "none": ``tenant_id=null`` is what has no tenant;
* VRFs are listed by name and route distinguisher, not by id, and only the
  route distinguisher is unique.
"""

from __future__ import annotations

import ipaddress
import itertools
from typing import Any
from urllib.parse import parse_qs, urlencode

import httpx
import pytest

from app.services.netbox_import import client as nb_client

URL = "https://netbox.test"
TOKEN = "0123456789" * 4

_STATUSES = {
    "ipam/prefixes": ("container", "active", "reserved", "deprecated"),
    "ipam/ip-addresses": ("active", "reserved", "deprecated", "dhcp", "slaac"),
}


def _net(cidr: str) -> Any:
    return ipaddress.ip_network(cidr, strict=False)


def _within(inner: Any, cidrs: list[str]) -> bool:
    """A blank one is no filter, and nothing is within one that is no network."""
    try:
        outer = [_net(c.strip()) for c in cidrs if c.strip()]
    except ValueError:
        return False
    return not outer or any(inner.version == o.version and inner.subnet_of(o) for o in outer)


class NetBoxServer:
    """Rows by list (``"ipam/vrfs"``), and every request that was made."""

    def __init__(self) -> None:
        self.rows: dict[str, list[dict[str, Any]]] = {}
        self.asked: list[tuple[str, dict[str, list[str]]]] = []
        self.page = 1000
        self.version = "4.7.8"
        self.statuses = dict(_STATUSES)  # an administrator can add some
        self._ids = itertools.count(501)
        self._given: set[str] = set()  # the ids of all rows, of those that are gone too

    # ── What is in it ───────────────────────────────────────────────── #

    def _put(self, kind: str, **row: Any) -> dict[str, Any]:
        row = {
            "id": next(self._ids),
            "description": "",
            "custom_fields": {},
            "tags": [],
            **row,
        }
        self.rows.setdefault(kind, []).append(row)
        self._given.add(str(row["id"]))
        return row

    @staticmethod
    def _ref(row: dict[str, Any] | None, *more: str) -> dict[str, Any] | None:
        """The short form in which a row names another one."""
        if row is None:
            return None
        return {k: row[k] for k in ("id", "name", *more)} | {"display": row["name"]}

    def tenant(self, name: str) -> dict[str, Any]:
        return self._put("tenancy/tenants", name=name, slug=name.lower(), group=None)

    def vrf(self, name: str, rd: str | None = None, *, tenant: Any = None, **row: Any) -> Any:
        return self._put("ipam/vrfs", name=name, rd=rd, tenant=self._ref(tenant, "slug"), **row)

    def aggregate(self, cidr: str) -> dict[str, Any]:
        return self._put("ipam/aggregates", prefix=cidr, rir=None, tenant=None)

    def prefix(
        self, cidr: str, *, vrf: Any = None, tenant: Any = None, status: str = "active"
    ) -> dict[str, Any]:
        return self._put(
            "ipam/prefixes",
            prefix=cidr,
            vrf=self._ref(vrf, "rd"),
            tenant=self._ref(tenant, "slug"),
            status={"value": status},
            scope_type=None,
            scope=None,
        )

    def address(
        self,
        cidr: str,
        name: str = "",
        *,
        vrf: Any = None,
        tenant: Any = None,
        status: str = "active",
    ) -> dict[str, Any]:
        return self._put(
            "ipam/ip-addresses",
            address=cidr,
            dns_name=f"{name}.example.com" if name else "",
            vrf=self._ref(vrf, "rd"),
            tenant=self._ref(tenant, "slug"),
            status={"value": status},
        )

    def ip_range(self, first: str, last: str, *, vrf: Any = None) -> dict[str, Any]:
        return self._put(
            "ipam/ip-ranges",
            start_address=first,
            end_address=last,
            vrf=self._ref(vrf, "rd"),
            status={"value": "active"},
        )

    # ── How it answers ──────────────────────────────────────────────── #

    def install(self, monkeypatch: pytest.MonkeyPatch) -> NetBoxServer:
        """Make this the server that the importer's client talks to."""
        real = httpx.AsyncClient

        def factory(**kw: Any) -> httpx.AsyncClient:
            kw.pop("verify", None)
            return real(transport=httpx.MockTransport(self._answer), **kw)

        monkeypatch.setattr(nb_client.httpx, "AsyncClient", factory)
        return self

    def _answer(self, request: httpx.Request) -> httpx.Response:
        kind = request.url.path.removeprefix("/api/").strip("/")
        if kind == "status":
            return httpx.Response(200, json={"netbox-version": self.version})
        asked = parse_qs(request.url.query.decode())
        self.asked.append((kind, asked))
        if "parent" in asked and self.version.startswith(("3.0", "3.1", "3.2")):
            asked = {**asked, "parent": asked["parent"][-1:]}
        rows = self.rows.get(kind, [])
        if kind == "ipam/vrfs":
            rows = sorted(rows, key=lambda r: (r["name"], r["rd"] is None, r["rd"] or "", r["id"]))
        refused = {
            key: [f"Select a valid choice. {value} is not one of the available choices."]
            for key, values in asked.items()
            for value in values
            if not self._knows(kind, key, value)
        }
        if refused:
            return httpx.Response(400, json=refused)
        rows = [r for r in rows if all(self._keeps(kind, r, k, v) for k, v in asked.items())]
        start = int(asked.get("offset", ["0"])[0])
        size = min(int(asked["limit"][0]), self.page)
        rest = None
        if start + size < len(rows):
            again = {**asked, "limit": [size], "offset": [start + size]}
            rest = f"http://internal-name/api/{kind}/?{urlencode(again, doseq=True)}"
        return httpx.Response(
            200, json={"count": len(rows), "next": rest, "results": rows[start : start + size]}
        )

    def _knows(self, kind: str, key: str, value: str) -> bool:
        """Whether ``value`` is one of the choices of a filter."""
        if key == "status":
            return value in self.statuses.get(kind, (value,))
        if key in ("vrf_id", "tenant_id") and value != "null":
            return value in self._given
        return True

    @staticmethod
    def _keeps(kind: str, row: dict[str, Any], key: str, values: list[str]) -> bool:
        """Whether ``row`` passes one filter of its list."""
        if key == "id":
            return str(row["id"]) in values
        if key in ("vrf_id", "tenant_id"):
            field = key.removesuffix("_id")
            return field not in row or str((row[field] or {"id": "null"})["id"]) in values
        cidr = row.get("prefix") or row.get("address") or row.get("start_address")
        if key == "status" and kind in _STATUSES:
            return row["status"]["value"] in values
        if key == "family" and cidr:
            return str(_net(cidr).version) in values
        if key == "within_include" and kind == "ipam/prefixes":
            return _within(_net(row["prefix"]), values)
        if key == "parent" and kind == "ipam/ip-addresses":
            return _within(_net(row["address"].split("/")[0]), values)
        return True
