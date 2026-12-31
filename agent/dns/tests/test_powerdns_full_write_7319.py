"""The full write of a PowerDNS server after a restore (#7319).

A restore has every server write all its zones again. Two things kept a zone from
serving what was restored:

* a zone that RFC 2136 clients write to is not swept, so a name that was an address
  and is an alias in the restored records (or the other way round) kept what it held.
  PowerDNS refuses a record beside an alias, and the name never got the restored one.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from tests.test_powerdns_serial_owner import FakePdns, _driver, _install

ZONE = "corp.test."
WWW = f"www.{ZONE}"
LAPTOP = f"laptop.{ZONE}"


class _Pdns(FakePdns):
    """As PowerDNS 5.0 has it: one PATCH is one transaction, worked off in its order,
    and a record that would stand beside an alias refuses the whole of it."""

    def handle(self, request: httpx.Request) -> httpx.Response:
        zone = self.zones.get(request.url.path.rsplit("/", 1)[-1])
        if request.method == "PATCH" and zone is not None:
            held = set(zone["rrsets"])
            for rs in json.loads(request.content)["rrsets"]:
                name, rtype = rs["name"].lower(), rs["type"]
                if rs.get("changetype") == "DELETE":
                    held.discard((name, rtype))
                    continue
                beside = {t for n, t in held if n == name and t != rtype}
                if "CNAME" in beside or (beside and rtype == "CNAME"):
                    self.calls.append(("REFUSED", request.url.path, rs))
                    return httpx.Response(
                        422,
                        json={"error": f"RRset {name} IN {rtype}: Conflicts with pre-existing RRset"},
                    )
                held.add((name, rtype))
        return super().handle(request)

    def reads(self) -> list[str]:
        """The zones that were read whole."""
        return [p for m, p, _ in self.calls if m == "GET" and p.count("/") == 2 and "?" not in p]


def _zone(name: str, serial: int, *rrsets: tuple[str, str, str], **extra: Any) -> dict[str, Any]:
    return {
        "name": name,
        "kind": "Native",
        "serial": serial,
        "rrsets": [
            {"name": n, "type": t, "ttl": 60, "records": [{"content": c, "disabled": False}]}
            for n, t, c in rrsets
        ]
        + [
            {
                "name": name,
                "type": "SOA",
                "ttl": 3600,
                "records": [
                    {
                        "content": f"ns1.{name} admin.{name} {serial} 10800 3600 604800 3600",
                        "disabled": False,
                    }
                ],
            }
        ],
        "update_acl": [{"network": "192.0.2.0/24"}],
        "update_tsig_keys": [],
        **extra,
    }


ADDRESS = (WWW, "A", "192.0.2.10")
ALIAS = (WWW, "CNAME", "web.corp.test.")


# ── a name that was an address and is an alias, and the other way round ──────


@pytest.mark.parametrize(
    ("before", "restored"), [(ADDRESS, ALIAS), (ALIAS, ADDRESS)], ids=["alias", "address"]
)
def test_a_name_that_changed_its_type_is_served_as_restored(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, before: Any, restored: Any
) -> None:
    fake = _Pdns()
    _install(monkeypatch, fake)
    drv = _driver(tmp_path)
    drv._reconcile_zones("k", [_zone(ZONE, 5, before)])
    fake.zones[ZONE]["rrsets"][(LAPTOP, "A")] = ["192.0.2.99"]  # a client's own update

    drv._reconcile_zones("k", [_zone(ZONE, 6, restored)])

    held = fake.zones[ZONE]["rrsets"]
    assert held == {(WWW, restored[1]): [restored[2]], (LAPTOP, "A"): ["192.0.2.99"]}
    assert fake.serial(ZONE) == 6
    assert not drv.refused_zones()
    assert not drv.unconverged_zones(), "the zone is reported, so the restore is over for it"
    landed = [c[2]["rrsets"] for c in fake.calls if c[0] == "PATCH"][-1]
    assert [(r["changetype"], r["type"]) for r in landed] == [
        ("DELETE", before[1]),
        ("REPLACE", restored[1]),
        ("REPLACE", "SOA"),
    ], "in one transaction, so the name always has a record"


def test_a_zone_that_clients_write_to_is_read_only_when_it_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The clients' records can be many, and a restore writes every zone."""
    fake = _Pdns()
    _install(monkeypatch, fake)
    drv = _driver(tmp_path)
    drv._reconcile_zones("k", [_zone(ZONE, 5, ADDRESS)])
    drv._reconcile_zones("k", [_zone(ZONE, 6, (WWW, "A", "192.0.2.11"))])
    assert fake.zones[ZONE]["rrsets"] == {(WWW, "A"): ["192.0.2.11"]}
    assert fake.reads() == []


def test_a_zone_that_cannot_be_read_keeps_its_refusal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = _Pdns()
    answer = fake.handle

    def unreadable(request: httpx.Request) -> httpx.Response:
        if request.method == "GET" and request.url.path.endswith(ZONE) and not request.url.query:
            raise httpx.ReadTimeout("timed out", request=request)
        return answer(request)

    monkeypatch.setattr(fake, "handle", unreadable)
    _install(monkeypatch, fake)
    drv = _driver(tmp_path)
    drv._reconcile_zones("k", [_zone(ZONE, 5, ADDRESS)])
    drv._reconcile_zones("k", [_zone(ZONE, 6, ALIAS, (LAPTOP, "A", "192.0.2.12"))])
    assert fake.zones[ZONE]["rrsets"] == {
        (WWW, "A"): ["192.0.2.10"],
        (LAPTOP, "A"): ["192.0.2.12"],
    }, "every other record is served"
    assert drv.unconverged_zones() == {"corp.test"}
