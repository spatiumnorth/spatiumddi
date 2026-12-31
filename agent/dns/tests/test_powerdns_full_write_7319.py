"""The full write of a PowerDNS server after a restore (#7319).

A restore has every server write all its zones again, and two things came in the way:

* a zone that RFC 2136 clients write to is not swept, so a name that was an address
  and is an alias in the restored records (or the other way round) kept what it held.
  PowerDNS refuses a record beside an alias, and the name never got the restored one;
* after each zone the agent had PowerDNS queue a NOTIFY, and waited for it. PowerDNS
  answers when it has looked the zone's name servers up. Without a resolver that answers,
  each zone took 10 s, before the next one was written and before any was reported.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from spatium_dns_agent.drivers import powerdns
from spatium_dns_agent.drivers.powerdns import PowerDNSDriver
from tests.test_powerdns_serial_owner import FakePdns, _driver, _install
from tests.test_sync_partial_apply import _bundle, _Client, _loop, _Resp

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
        answer = super().handle(request)
        if request.method == "GET" and request.url.path.endswith("/zones"):
            listed = [{**z, "serial": self.serial(z["name"])} for z in answer.json()]
            return httpx.Response(200, json=listed)
        return answer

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


def test_what_does_not_stand_in_the_way_stays(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A client can have an address of its own at one of our names, and no server may have
    reported it yet. An alias at another name is no reason to take it away."""
    fake = _Pdns()
    _install(monkeypatch, fake)
    drv = _driver(tmp_path)
    ours = (LAPTOP, "A", "192.0.2.20")
    drv._reconcile_zones("k", [_zone(ZONE, 5, ADDRESS, ours)])
    fake.zones[ZONE]["rrsets"][(LAPTOP, "AAAA")] = ["2001:db8::99"]  # a client's own update

    drv._reconcile_zones("k", [_zone(ZONE, 6, ALIAS, ours)])

    assert fake.zones[ZONE]["rrsets"] == {
        (WWW, "CNAME"): [ALIAS[2]],
        (LAPTOP, "A"): [ours[2]],
        (LAPTOP, "AAAA"): ["2001:db8::99"],
    }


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


# ── the secondaries are told when everything is written and reported ─────────


class _NoResolver(_Pdns):
    """Its lookup of a zone's name servers never ends: a NOTIFY request runs into the
    limit the agent gave it, and the clock with it."""

    now = 1000.0

    def handle(self, request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/notify"):
            self.calls.append(("NOTIFY", request.url.path, None))
            self.now += request.extensions["timeout"]["read"]
            raise httpx.ReadTimeout("timed out", request=request)
        return super().handle(request)


class _Server(PowerDNSDriver):
    """The driver without its daemon: it writes the zones of the bundle."""

    def render(self, bundle: dict[str, Any]) -> None:
        self.payload = bundle["payload"]

    def validate(self) -> None:
        return None

    def swap_and_reload(self) -> None:
        self._reconcile_zones("k", self.payload)

    def daemon_running(self) -> bool:
        return True


@pytest.mark.parametrize("zones", [2, 60])
def test_a_full_write_waits_for_no_notify(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, zones: int
) -> None:
    fake = _NoResolver()
    _install(monkeypatch, fake)
    monkeypatch.setattr(powerdns.time, "monotonic", lambda: fake.now)
    names = [f"z{i}.test." for i in range(zones)]
    driver = _Server(tmp_path)
    driver._reconcile_zones("k", [_zone(n, 5, kind="Master") for n in names])
    fake.calls.clear()
    loop = _loop(tmp_path, driver, monkeypatch)  # type: ignore[arg-type]
    op = {
        "op_id": "1",
        "op": "create",
        "zone_name": names[0],
        "dispatch": 0,
        "target_serial": 7,
        "record": {
            "name": "new",
            "type": "A",
            "value": "192.0.2.3",
            "rrset": {"ttl": 60, "members": [{"value": "192.0.2.3"}]},
        },
    }
    bundle = {
        **_bundle("restored"),
        "zones": [{"name": n, "serial": 6} for n in names],
        "payload": [_zone(n, 6, kind="Master") for n in names],
        "pending_record_ops": [op],
    }

    class Api(_Client):
        def get(self, *args: Any, **kwargs: Any) -> _Resp:
            if not fake.calls:
                return super().get(*args, **kwargs)
            loop.stop()
            resp = _Resp({})
            resp.status_code = 304
            return resp

        def post(self, url: str, *args: Any, **kwargs: Any) -> _Resp:
            if url.endswith("/zone-state"):
                fake.calls.append(("REPORT", str(len(kwargs["json"]["zones"])), None))
            return _Resp({})

    monkeypatch.setattr(loop, "_client", lambda **_: Api(bundle))

    loop.run()

    steps = {"PATCH", "REPORT", "NOTIFY"}
    done = [m if m != "REPORT" else (m, p) for m, p, _ in fake.calls if m in steps]
    # Every zone is written, then reported, then the op is applied and reported.
    assert done[: zones + 3] == ["PATCH"] * zones + [
        ("REPORT", str(zones)),
        "PATCH",
        ("REPORT", "1"),
    ]
    # One request ran into the limit. The rest is PowerDNS's own to send.
    assert done[zones + 3 :] == ["NOTIFY"]
    assert fake.now == 1000.0 + powerdns._PDNS_API_TIMEOUT


def test_every_zone_is_asked_for_once(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fake = _Pdns()
    _install(monkeypatch, fake)
    drv = _driver(tmp_path)
    names = [f"z{i}.test." for i in range(3)]
    for serial in (5, 6, 7):
        drv._reconcile_zones("k", [_zone(n, serial, kind="Master") for n in names])
    for _ in range(2):
        drv.send_due_notifies()
    asked = [p for m, p, _ in fake.calls if p.endswith("/notify")]
    assert asked == [f"/zones/{n}/notify" for n in names]
