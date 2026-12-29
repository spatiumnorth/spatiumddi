"""Edits and deletes at the hosted providers that keep one row per value
(#7075, #7078, #7089): Cloudflare, DigitalOcean, Linode, Vultr.

Each fake below holds its rows and gives them back in the PROVIDER's spelling,
as the issues quote it (no root dot, SRV split into fields, a TXT in quotation
marks, a CAA in ``data`` / ``tag``), refuses what the real API refuses, and
adds one more row on every POST. The assertions read what the provider holds,
not which requests were sent. Nothing touches the network.
"""

from __future__ import annotations

import itertools
import json
from typing import Any

import pytest
import structlog

from app.drivers.dns._cloud_base import CloudDNSError
from app.drivers.dns.base import RecordChange, RecordData, RRsetData, RRsetMember
from app.drivers.dns.cloudflare import CloudflareDNSDriver
from app.drivers.dns.digitalocean import DigitalOceanDNSDriver
from app.drivers.dns.linode import LinodeDNSDriver
from app.drivers.dns.vultr import VultrDNSDriver

ZONE = "example.com"
# Rows per page, whatever the driver asks for: a name's rows span pages.
PAGE = 2


class _Response:
    def __init__(self, status_code: int, payload: Any) -> None:
        self.status_code = status_code
        self._payload = payload

    def json(self) -> Any:
        return self._payload


class _Provider:
    """An in-memory provider behind the driver's ``_client`` seam."""

    driver_cls: type
    records_path: str

    def __init__(self) -> None:
        self.rows: list[dict[str, Any]] = []
        self.writes: list[str] = []
        self.fail: dict[str, int] = {}  # verb -> how many calls answer 500
        self._ids = itertools.count(1)

    async def __aenter__(self) -> _Provider:
        return self

    async def __aexit__(self, *exc: Any) -> bool:
        return False

    def driver(self, monkeypatch: pytest.MonkeyPatch) -> Any:
        drv = self.driver_cls()
        monkeypatch.setattr(drv, "_client", lambda token: self)
        return drv

    def _broken(self, verb: str) -> _Response | None:
        if self.fail.get(verb, 0) <= 0:
            return None
        self.fail[verb] -= 1
        return self.error(500, "try again")

    async def get(self, path: str, params: Any = None, headers: Any = None) -> _Response:
        lookup = self.zone_lookup(path)
        if lookup is not None:
            return lookup
        rows = self.filtered(params or {}, headers or {})
        return self.page(rows, params or {})

    async def post(self, path: str, json: Any = None) -> _Response:
        if (broken := self._broken("post")) is not None:
            return broken
        row, refusal = self.stored(dict(json))
        if refusal:
            return self.error(422, refusal)
        row["id"] = next(self._ids)
        self.rows.append(row)
        self.writes.append("post")
        return self.ok(row)

    async def put(self, path: str, json: Any = None) -> _Response:
        if (broken := self._broken("put")) is not None:
            return broken
        row, refusal = self.stored(dict(json), replacing=path.rsplit("/", 1)[1])
        if refusal:
            return self.error(422, refusal)
        index = self._index(path)
        row["id"] = self.rows[index]["id"]
        self.rows[index] = row
        self.writes.append("put")
        return self.ok(row)

    patch = put

    async def delete(self, path: str, params: Any = None) -> _Response:
        if (broken := self._broken("delete")) is not None:
            return broken
        del self.rows[self._index(path)]
        self.writes.append("delete")
        return self.ok({})

    def _index(self, path: str) -> int:
        rid = path.rsplit("/", 1)[1]
        return next(i for i, r in enumerate(self.rows) if str(r["id"]) == rid)

    def seed(self, **row: Any) -> None:
        """A row somebody made at the provider, in the provider's spelling."""
        row["id"] = next(self._ids)
        self.rows.append(row)

    def zone_lookup(self, path: str) -> _Response | None:
        return None

    def filtered(self, params: dict, headers: dict) -> list[dict[str, Any]]:
        return self.rows

    # Per provider: what is held, as (name, type, spelled value).
    def held(self) -> list[tuple[str, str, str]]:
        raise NotImplementedError


class _DigitalOcean(_Provider):
    driver_cls = DigitalOceanDNSDriver

    def error(self, status: int, message: str) -> _Response:
        return _Response(status, {"id": "x", "message": message})

    def ok(self, row: dict) -> _Response:
        return _Response(201, {"domain_record": row})

    def page(self, rows: list, params: dict) -> _Response:
        page = params.get("page", 1)
        links = {"pages": {"next": "more"}} if page * PAGE < len(rows) else {}
        body = {"domain_records": rows[(page - 1) * PAGE : page * PAGE], "links": links}
        return _Response(200, body)

    def stored(self, row: dict, replacing: str = "") -> tuple[dict, str]:
        rtype, data = row["type"], row["data"]
        wants_dot = rtype in ("CNAME", "MX", "NS", "SRV") or (
            rtype == "CAA" and row.get("tag") in ("issue", "issuewild")
        )
        if wants_dot:
            if not data.endswith("."):
                return row, "Data needs to end with a dot (.)"
            row["data"] = data[:-1]
        row.setdefault("ttl", 1800)
        return row, ""

    def held(self) -> list[tuple[str, str, str]]:
        return [(r["name"], r["type"], r["data"]) for r in self.rows]


class _Linode(_Provider):
    driver_cls = LinodeDNSDriver

    def error(self, status: int, message: str) -> _Response:
        return _Response(status, {"errors": [{"reason": message}]})

    def ok(self, row: dict) -> _Response:
        return _Response(200, row)

    def zone_lookup(self, path: str) -> _Response | None:
        if path != "/domains":
            return None
        return _Response(200, {"data": [{"id": 42, "domain": ZONE}], "pages": 1})

    def filtered(self, params: dict, headers: dict) -> list[dict[str, Any]]:
        wanted = json.loads(headers.get("X-Filter", "{}"))
        return [r for r in self.rows if all(r.get(k) == v for k, v in wanted.items())]

    def page(self, rows: list, params: dict) -> _Response:
        page = params.get("page", 1)
        pages = max(1, -(-len(rows) // PAGE))
        return _Response(200, {"data": rows[(page - 1) * PAGE : page * PAGE], "pages": pages})

    def stored(self, row: dict, replacing: str = "") -> tuple[dict, str]:
        row["target"] = row["target"].rstrip(".")
        if row["type"] == "SRV":
            # ``name`` is unused: it is built from service and protocol.
            if not row.get("service") or not row.get("protocol"):
                return row, "service and protocol are required"
            row["name"] = f"_{row.pop('service')}._{row.pop('protocol')}"
        return row, ""

    def held(self) -> list[tuple[str, str, str]]:
        return [(r["name"], r["type"], r["target"]) for r in self.rows]


class _Vultr(_Provider):
    driver_cls = VultrDNSDriver

    def error(self, status: int, message: str) -> _Response:
        return _Response(status, {"error": message})

    def ok(self, row: dict) -> _Response:
        return _Response(201, {"record": row})

    def page(self, rows: list, params: dict) -> _Response:
        start = int(params.get("cursor") or 0)
        more = str(start + PAGE) if start + PAGE < len(rows) else ""
        body = {"records": rows[start : start + PAGE], "meta": {"links": {"next": more}}}
        return _Response(200, body)

    def stored(self, row: dict, replacing: str = "") -> tuple[dict, str]:
        if row["type"] in ("CNAME", "MX", "NS", "PTR"):
            row["data"] = row["data"].rstrip(".")
        if row["type"] == "TXT" and not row["data"].startswith('"'):
            row["data"] = f'"{row["data"]}"'
        return row, ""

    def held(self) -> list[tuple[str, str, str]]:
        return [(r["name"], r["type"], r["data"]) for r in self.rows]


class _Cloudflare(_Provider):
    driver_cls = CloudflareDNSDriver

    def error(self, status: int, message: str) -> _Response:
        return _Response(status, {"success": False, "errors": [{"message": message}]})

    def ok(self, row: dict) -> _Response:
        return _Response(200, {"success": True, "result": row})

    def _envelope(self, result: list, total_pages: int = 1) -> _Response:
        info = {"total_pages": total_pages}
        return _Response(200, {"success": True, "result": result, "result_info": info})

    def zone_lookup(self, path: str) -> _Response | None:
        return self._envelope([{"id": "zid"}]) if path == "/zones" else None

    def filtered(self, params: dict, headers: dict) -> list[dict[str, Any]]:
        # ``content`` is matched exactly, as the API documents it.
        keys = [k for k in ("name", "type", "content") if k in params]
        return [r for r in self.rows if all(r.get(k) == params[k] for k in keys)]

    def page(self, rows: list, params: dict) -> _Response:
        page = params.get("page", 1)
        pages = max(1, -(-len(rows) // PAGE))
        return self._envelope(rows[(page - 1) * PAGE : page * PAGE], pages)

    def stored(self, row: dict, replacing: str = "") -> tuple[dict, str]:
        rtype = row["type"]
        if rtype == "CAA":
            data = row.get("data") or {}
            if "flags" not in data:
                return row, "flags is a required data field."
            row["content"] = f'{data["flags"]} {data["tag"]} "{data["value"]}"'
        elif rtype == "SRV":
            data = row["data"]
            data["target"] = data["target"].rstrip(".")
            row["priority"] = data["priority"]
            row["content"] = f'{data["weight"]} {data["port"]} {data["target"]}'
        elif rtype in ("CNAME", "MX", "NS", "PTR"):
            row["content"] = row["content"].rstrip(".")
        others = [r for r in self.rows if str(r["id"]) != replacing]
        at_name = [r for r in others if r["name"] == row["name"]]
        if any(r["type"] == rtype and r["content"] == row["content"] for r in at_name) and (
            rtype != "MX"
            or any(
                r["content"] == row["content"] and r.get("priority") == row.get("priority")
                for r in at_name
            )
        ):
            return row, "An identical record already exists."
        if rtype == "CNAME" and at_name:
            return row, "An A, AAAA, or CNAME record with that host already exists."
        return row, ""

    def held(self) -> list[tuple[str, str, str]]:
        def relative(name: str) -> str:
            return "@" if name == ZONE else name.removesuffix("." + ZONE)

        return [(relative(r["name"]), r["type"], r["content"]) for r in self.rows]


PROVIDERS = [_Cloudflare, _DigitalOcean, _Linode, _Vultr]


@pytest.fixture(params=PROVIDERS, ids=lambda c: c.__name__.strip("_"))
def provider(request: pytest.FixtureRequest) -> _Provider:
    return request.param()


class _Server:
    id = "srv-1"
    name = "hosted"
    credentials_encrypted = b"x"


def _rec(rtype: str, value: str, name: str = "www", **fields: Any) -> RecordData:
    fields.setdefault("ttl", 300)
    return RecordData(name=name, record_type=rtype, value=value, **fields)


def _member(rec: RecordData) -> RRsetMember:
    return RRsetMember(rec.value, rec.priority, rec.weight, rec.port)


async def _apply(
    drv: Any, op: str, rec: RecordData, *others: RecordData, rrset: bool = True
) -> None:
    """One op as ``record_ops`` hands it over: ``others`` are the other values
    the database holds at the name; a delete's set is only those."""
    members = [_member(o) for o in others]
    if op != "delete":
        members.append(_member(rec))
    change = RecordChange(
        op=op,
        zone_name=ZONE + ".",
        record=rec,
        target_serial=1,
        rrset=RRsetData(ttl=rec.ttl, members=tuple(members)) if rrset else None,
    )
    await drv._apply_record(_Server(), {"api_token": "tok"}, change)


async def _pulled(drv: Any) -> list[tuple[str, str, str]]:
    rows = await drv._list_zone_records(_Server(), {"api_token": "tok"}, ZONE)
    return sorted((r.name, r.record_type, r.value) for r in rows)


# ── #7075: an edit replaces the old value ───────────────────────────────


@pytest.mark.parametrize(
    ("rtype", "old", "new", "fields"),
    [
        ("A", "192.0.2.10", "192.0.2.20", {}),
        ("TXT", "v=DMARC1; p=none", "v=DMARC1; p=quarantine", {}),
        ("CNAME", "old.example.net.", "new.example.net.", {}),
        ("MX", "mail.example.net.", "mx2.example.net.", {"priority": 10}),
    ],
)
async def test_edit_leaves_only_the_new_value_and_delete_leaves_nothing(
    monkeypatch: pytest.MonkeyPatch,
    provider: _Provider,
    rtype: str,
    old: str,
    new: str,
    fields: dict,
) -> None:
    drv = provider.driver(monkeypatch)
    await _apply(drv, "create", _rec(rtype, old, **fields))
    await _apply(drv, "update", _rec(rtype, new, **fields))

    assert len(provider.rows) == 1
    assert new.rstrip(".") in provider.held()[0][2]

    await _apply(drv, "delete", _rec(rtype, new, **fields))
    assert provider.rows == []


async def test_edit_of_one_of_two_values_keeps_the_other(
    monkeypatch: pytest.MonkeyPatch, provider: _Provider
) -> None:
    drv = provider.driver(monkeypatch)
    one, two = _rec("A", "192.0.2.10"), _rec("A", "192.0.2.11")
    await _apply(drv, "create", one)
    await _apply(drv, "create", two, one)
    await _apply(drv, "update", _rec("A", "192.0.2.20"), two)

    assert sorted(v for _, _, v in provider.held()) == ["192.0.2.11", "192.0.2.20"]


async def test_cname_is_changed_in_place(
    monkeypatch: pytest.MonkeyPatch, provider: _Provider
) -> None:
    drv = provider.driver(monkeypatch)
    await _apply(drv, "create", _rec("CNAME", "old.example.net."))
    provider.writes.clear()
    await _apply(drv, "update", _rec("CNAME", "new.example.net."))

    assert provider.writes == ["put"]


async def test_ttl_edit_of_a_dotted_target_adds_no_second_row(
    monkeypatch: pytest.MonkeyPatch, provider: _Provider
) -> None:
    drv = provider.driver(monkeypatch)
    await _apply(drv, "create", _rec("CNAME", "shops.example.net."))
    await _apply(drv, "update", _rec("CNAME", "shops.example.net.", ttl=600))

    assert [r.get("ttl", r.get("ttl_sec")) for r in provider.rows] == [600]


# ── #7078: a delete finds the provider's spelling ───────────────────────

_DELETED = {
    "a": _rec("A", "192.0.2.10"),
    "aaaa": _rec("AAAA", "2001:db8:0:0:0:0:0:1"),
    "cname": _rec("CNAME", "Shops.Example.net."),
    "mx": _rec("MX", "mail.example.net.", name="@", priority=10),
    "ns": _rec("NS", "ns1.example.net.", name="sub"),
    "ptr": _rec("PTR", "host.example.com.", name="10"),
    "txt": _rec("TXT", "v=spf1 include:_spf.example.net ~all"),
    "txt-quoted": _rec("TXT", '"hello world"'),
    "srv": _rec("SRV", "sip.example.net.", name="_sip._tcp", priority=10, weight=5, port=5060),
    "caa": _rec("CAA", '0 issue "letsencrypt.org"', name="@"),
    "wildcard": _rec("A", "192.0.2.10", name="*"),
}


@pytest.mark.parametrize("rec", _DELETED.values(), ids=_DELETED.keys())
async def test_delete_removes_the_record(
    monkeypatch: pytest.MonkeyPatch, provider: _Provider, rec: RecordData
) -> None:
    drv = provider.driver(monkeypatch)
    await _apply(drv, "create", rec)
    assert len(provider.rows) == 1
    # A replay finds what it wrote, whatever the spelling: no second row.
    await _apply(drv, "create", rec)
    assert len(provider.rows) == 1

    await _apply(drv, "delete", rec)
    assert provider.rows == []


@pytest.mark.parametrize("rec", _DELETED.values(), ids=_DELETED.keys())
async def test_delete_without_a_set_removes_the_record(
    monkeypatch: pytest.MonkeyPatch, provider: _Provider, rec: RecordData
) -> None:
    drv = provider.driver(monkeypatch)
    await _apply(drv, "create", rec)
    await _apply(drv, "delete", rec, rrset=False)
    assert provider.rows == []


async def test_delete_keeps_the_row_of_a_record_that_differs_only_in_spelling(
    monkeypatch: pytest.MonkeyPatch, provider: _Provider
) -> None:
    drv = provider.driver(monkeypatch)
    plain, dotted = _rec("CNAME", "a.example.net"), _rec("CNAME", "a.example.net.")
    await _apply(drv, "create", dotted)
    await _apply(drv, "delete", plain, dotted)

    assert len(provider.rows) == 1


async def test_delete_that_matches_nothing_removes_nothing_and_says_so(
    monkeypatch: pytest.MonkeyPatch, provider: _Provider
) -> None:
    drv = provider.driver(monkeypatch)
    await _apply(drv, "create", _rec("A", "192.0.2.10"))

    with structlog.testing.capture_logs() as logs:
        await _apply(drv, "delete", _rec("A", "192.0.2.99"))

    assert len(provider.rows) == 1
    assert [e for e in logs if e["event"] == "cloud_dns.delete_left_other_rows"]


# ── Rows somebody else made ─────────────────────────────────────────────


async def test_hand_made_rows(monkeypatch: pytest.MonkeyPatch, provider: _Provider) -> None:
    """A second value at the same name + type survives a delete and goes on
    the next write of the set (as Cloudflare since #783). Another type or
    name is never touched."""
    drv = provider.driver(monkeypatch)
    for rec in (
        _rec("A", "192.0.2.10"),
        _rec("A", "192.0.2.77", name="hand"),
        _rec("TXT", "hand made"),
    ):
        await _apply(drv, "create", rec)
    await _apply(drv, "create", _rec("A", "192.0.2.99", name="other"))
    # Make the last one a second value at www.
    row = provider.rows[-1]
    row["name"] = provider.rows[0]["name"]
    await _apply(drv, "create", _rec("A", "192.0.2.50", name="gone"))
    await _apply(drv, "delete", _rec("A", "192.0.2.50", name="gone"))
    assert len(provider.rows) == 4

    await _apply(drv, "update", _rec("A", "192.0.2.20"))

    # Vultr's TXT reads back in quotation marks.
    pulled = [(n, t, v.strip('"')) for n, t, v in await _pulled(drv)]
    assert pulled == [
        ("hand", "A", "192.0.2.77"),
        ("www", "A", "192.0.2.20"),
        ("www", "TXT", "hand made"),
    ]


async def test_an_empty_set_on_an_update_is_not_delete_everything(
    monkeypatch: pytest.MonkeyPatch, provider: _Provider
) -> None:
    drv = provider.driver(monkeypatch)
    await _apply(drv, "create", _rec("A", "192.0.2.10"))
    change = RecordChange(
        op="update",
        zone_name=ZONE + ".",
        record=_rec("A", "192.0.2.20"),
        target_serial=1,
        rrset=RRsetData(ttl=300, members=()),
    )
    await drv._apply_record(_Server(), {"api_token": "tok"}, change)

    assert sorted(v for _, _, v in provider.held()) == ["192.0.2.10", "192.0.2.20"]


@pytest.mark.parametrize(
    ("cls", "own"),
    [(_DigitalOcean, "ns1.digitalocean.com."), (_Vultr, "ns1.vultr.com")],
)
async def test_the_providers_own_apex_ns_stays(
    monkeypatch: pytest.MonkeyPatch, cls: type[_Provider], own: str
) -> None:
    provider = cls()
    drv = provider.driver(monkeypatch)
    await _apply(drv, "create", _rec("NS", own, name="@"))
    await _apply(drv, "create", _rec("NS", "ns9.example.net.", name="@"))

    assert len(provider.rows) == 2


@pytest.mark.parametrize(("typed", "real"), [("www.example.com", "www"), ("example.com", "@")])
async def test_a_name_typed_with_the_zone_in_it_leaves_the_other_name_alone(
    monkeypatch: pytest.MonkeyPatch, provider: _Provider, typed: str, real: str
) -> None:
    """``www.example.com`` as a record name is ``www.example.com.example.com``
    to the database, whose set for it does not hold ``www``'s values."""
    drv = provider.driver(monkeypatch)
    await _apply(drv, "create", _rec("A", "192.0.2.10", name=real))
    await _apply(drv, "create", _rec("A", "192.0.2.99", name=typed))
    await _apply(drv, "update", _rec("A", "192.0.2.98", name=typed))

    assert "192.0.2.10" in [v for _, _, v in provider.held()]


# ── Failure half way, pagination ────────────────────────────────────────


@pytest.mark.parametrize("verb", ["post", "delete"])
async def test_a_failed_edit_is_reported_and_converges_on_retry(
    monkeypatch: pytest.MonkeyPatch, provider: _Provider, verb: str
) -> None:
    drv = provider.driver(monkeypatch)
    await _apply(drv, "create", _rec("A", "192.0.2.10"))
    provider.fail[verb] = 1

    with pytest.raises(CloudDNSError):
        await _apply(drv, "update", _rec("A", "192.0.2.20"))
    # The name is never left unanswered.
    assert "192.0.2.10" in [v for _, _, v in provider.held()]

    await _apply(drv, "update", _rec("A", "192.0.2.20"))
    assert [v for _, _, v in provider.held()] == ["192.0.2.20"]


async def test_rows_beyond_the_first_page_are_replaced_and_deleted(
    monkeypatch: pytest.MonkeyPatch, provider: _Provider
) -> None:
    drv = provider.driver(monkeypatch)
    records = [_rec("A", f"192.0.2.{n}") for n in range(1, 6)]
    for i, rec in enumerate(records):
        await _apply(drv, "create", rec, *records[:i])

    await _apply(drv, "update", _rec("A", "192.0.2.50"), *records[:4])
    assert sorted(v for _, _, v in provider.held()) == sorted(
        [r.value for r in records[:4]] + ["192.0.2.50"]
    )

    await _apply(drv, "delete", records[3])
    assert "192.0.2.4" not in [v for _, _, v in provider.held()]
    assert len(provider.rows) == 4


# ── #7089: CAA and SRV reach the provider ───────────────────────────────


@pytest.mark.parametrize("key", ["caa", "srv"])
async def test_caa_and_srv_reach_the_provider_and_can_be_edited(
    monkeypatch: pytest.MonkeyPatch, provider: _Provider, key: str
) -> None:
    drv = provider.driver(monkeypatch)
    rec = _DELETED[key]
    await _apply(drv, "create", rec)
    changed = (
        _rec("CAA", '0 issue "pki.example.net"', name="@")
        if key == "caa"
        else _rec("SRV", "sip2.example.net.", name="_sip._tcp", priority=10, weight=5, port=5061)
    )
    await _apply(drv, "update", changed)

    [(name, rtype, value)] = await _pulled(drv)
    assert (name, rtype) == (changed.name, changed.record_type)
    assert ("pki.example.net" if key == "caa" else "sip2.example.net") in value


async def test_linode_refuses_an_srv_below_a_host(monkeypatch: pytest.MonkeyPatch) -> None:
    provider = _Linode()
    drv = provider.driver(monkeypatch)
    rec = _rec("SRV", "sip.example.net", name="_sip._tcp.office", priority=1, weight=1, port=1)

    with pytest.raises(CloudDNSError, match="_service._protocol"):
        await _apply(drv, "create", rec)
    assert provider.rows == []
    # Nothing was published, so its delete is done.
    await _apply(drv, "delete", rec)
