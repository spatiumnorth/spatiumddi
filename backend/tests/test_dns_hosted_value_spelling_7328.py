"""A value in another spelling than the provider returns is the same value (#7328).

The real drivers run against in-memory stand-ins which hold the value as the
provider would give it back (an IPv6 address in its short form, a host name in
lower case with a root dot); SpatiumDDI's record has it as typed.
"""

from __future__ import annotations

import uuid
from types import SimpleNamespace
from typing import Any

import pytest

from app.core.crypto import encrypt_dict
from app.drivers.dns import get_driver
from app.drivers.dns._cloud_base import rdata_key
from app.drivers.dns.base import RecordChange, RecordData, RRsetData, RRsetMember
from tests import dns_hosted_stand_ins as hosted
from tests.dns_hosted_txt_stand_ins import Google, Route53
from tests.test_dns_hetzner import _NOT_FOUND, _action, _FakeClient, _FakeResponse, _rrset

ZONE = "example.com."
TTL = 300
CREDS = {**hosted.CREDS, "route53": {"access_key_id": "a", "secret_access_key": "s"}}
DRIVERS = ("route53", "google_dns", "azure_dns")

# rtype -> (as typed: value + numbers, as the provider holds it, a second value)
LONG_V6 = "2001:0DB8:0:0::10"
SHORT_V6 = "2001:db8::10"
CASES: dict[str, tuple[dict[str, Any], str, str]] = {
    "AAAA": ({"value": LONG_V6}, SHORT_V6, "2001:db8::99"),
    "NS": ({"value": "NS1.Example.NET"}, "ns1.example.net.", "ns2.example.net."),
    "PTR": ({"value": "Host.Example.NET"}, "host.example.net.", "other.example.net."),
    "MX": (
        {"value": "Mail.Example.NET", "priority": 10},
        "10 mail.example.net.",
        "20 backup.example.net.",
    ),
    "SRV": (
        {"value": "SIP.Example.NET", "priority": 0, "weight": 5, "port": 5060},
        "0 5 5060 sip.example.net.",
        "1 5 5060 sip2.example.net.",
    ),
}
AZURE_FIELDS = {
    "AAAA": ("aaaa_records", ("ipv6_address",)),
    "NS": ("ns_records", ("nsdname",)),
    "PTR": ("ptr_records", ("ptrdname",)),
    "MX": ("mx_records", ("preference", "exchange")),
    "SRV": ("srv_records", ("priority", "weight", "port", "target")),
    "TXT": ("txt_records", ("value",)),
    "CAA": ("caa_records", ("flags", "tag", "value")),
}


class _Azure:
    """One record set, of any type in ``AZURE_FIELDS``."""

    def __init__(self) -> None:
        self.entries: list[dict[str, Any]] | None = None
        self.ttl = TTL
        self.writes = 0
        self.record_sets = SimpleNamespace(
            get=self._get, create_or_update=self._put, delete=self._delete
        )

    def _get(self, rg: str, zone: str, name: str, rtype: str) -> Any:
        if self.entries is None:
            return None
        records = [SimpleNamespace(**e) for e in self.entries]
        return SimpleNamespace(ttl=self.ttl, **{AZURE_FIELDS[rtype][0]: records})

    def _put(self, rg: str, zone: str, name: str, rtype: str, params: Any) -> None:
        self.entries = [dict(e) for e in params[AZURE_FIELDS[rtype][0]]]
        self.ttl = params["ttl"]
        self.writes += 1

    def _delete(self, rg: str, zone: str, name: str, rtype: str) -> None:
        self.entries = None
        self.writes += 1


class _World:
    """The set at ``host`` + one type at one provider, values as rdata text."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, driver: str, rtype: str) -> None:
        self.driver, self.rtype = driver, rtype
        self.cloud: Any = {"route53": Route53, "google_dns": Google}.get(driver)
        self.cloud = self.cloud(ZONE) if self.cloud else _Azure()
        monkeypatch.setattr(type(get_driver(driver)), "_client", lambda s, c: self.cloud)

    def hold(self, *values: str) -> None:
        if self.driver != "azure_dns":
            self.cloud.put("host", *values, rtype=self.rtype)
            return
        fields = AZURE_FIELDS[self.rtype][1]
        entries = []
        for value in values:
            parts: list[Any] = value.split() if len(fields) > 1 else [value]
            parts = [int(p) if p.isdigit() else p for p in parts]
            entries.append(dict(zip(fields, parts, strict=True)))
        self.cloud.entries = entries

    def values(self) -> list[str]:
        if self.driver == "route53":
            return sorted(
                r["Value"] for s in self.cloud.rrsets.values() for r in s["ResourceRecords"]
            )
        if self.driver == "google_dns":
            return sorted(v for s in self.cloud.rrsets for v in s.rrdatas)
        fields = AZURE_FIELDS[self.rtype][1]
        return sorted(" ".join(str(e[f]) for f in fields) for e in self.cloud.entries or [])

    def ttl(self) -> int:
        if self.driver == "route53":
            return next(iter(self.cloud.rrsets.values()))["TTL"]
        if self.driver == "google_dns":
            return self.cloud.rrsets[0].ttl
        return self.cloud.ttl

    async def apply(
        self, op: str, typed: dict[str, Any], survivors: list[dict[str, Any]] | None = None
    ) -> None:
        record = RecordData(name="host", record_type=self.rtype, ttl=None, **typed)
        rrset = None
        if survivors is not None:
            rrset = RRsetData(ttl=TTL, members=tuple(RRsetMember(**m) for m in survivors))
        change = RecordChange(op=op, zone_name=ZONE, record=record, target_serial=1, rrset=rrset)
        server = SimpleNamespace(
            id=uuid.uuid4(),
            name=self.driver,
            credentials_encrypted=encrypt_dict(CREDS[self.driver]),
        )
        await get_driver(self.driver).apply_record_change(server, change)


@pytest.mark.parametrize("driver", DRIVERS)
@pytest.mark.parametrize("rtype", CASES)
async def test_delete_takes_the_value_out_and_keeps_the_rest(
    monkeypatch: pytest.MonkeyPatch, driver: str, rtype: str
) -> None:
    typed, held, other = CASES[rtype]
    world = _World(monkeypatch, driver, rtype)
    world.hold(held, other)

    await world.apply("delete", typed, survivors=[])

    assert world.values() == [other]
    assert world.ttl() == TTL


@pytest.mark.parametrize("driver", DRIVERS)
async def test_delete_of_the_only_value_removes_the_set(
    monkeypatch: pytest.MonkeyPatch, driver: str
) -> None:
    world = _World(monkeypatch, driver, "AAAA")
    world.hold(SHORT_V6)

    await world.apply("delete", {"value": LONG_V6})

    assert world.values() == []


@pytest.mark.parametrize("driver", DRIVERS)
@pytest.mark.parametrize("rtype", CASES)
async def test_a_value_that_is_not_there_writes_nothing(
    monkeypatch: pytest.MonkeyPatch, driver: str, rtype: str
) -> None:
    typed, _held, other = CASES[rtype]
    world = _World(monkeypatch, driver, rtype)
    world.hold(other)

    await world.apply("delete", typed, survivors=[])

    assert world.values() == [other]
    assert world.cloud.writes == 0


@pytest.mark.parametrize("driver", DRIVERS)
async def test_delete_keeps_the_value_another_record_still_has(
    monkeypatch: pytest.MonkeyPatch, driver: str
) -> None:
    """The same address is stored twice, in two spellings: one is deleted."""
    world = _World(monkeypatch, driver, "AAAA")
    world.hold(SHORT_V6)

    await world.apply("delete", {"value": LONG_V6}, survivors=[{"value": SHORT_V6}])

    assert world.values() == [SHORT_V6]


@pytest.mark.parametrize("driver", DRIVERS)
async def test_update_sends_one_spelling_of_each_value(
    monkeypatch: pytest.MonkeyPatch, driver: str
) -> None:
    world = _World(monkeypatch, driver, "AAAA")
    world.hold("2001:db8::1", "2001:db8::99")

    # 2001:db8::1 is replaced; the other value is stored twice.
    await world.apply(
        "update",
        {"value": LONG_V6},
        survivors=[{"value": LONG_V6}, {"value": SHORT_V6}, {"value": "2001:db8::99"}],
    )

    assert world.values() == sorted([LONG_V6, "2001:db8::99"])


@pytest.mark.parametrize("driver", DRIVERS)
async def test_create_of_a_value_already_there_adds_no_second_one(
    monkeypatch: pytest.MonkeyPatch, driver: str
) -> None:
    world = _World(monkeypatch, driver, "AAAA")
    world.hold(SHORT_V6)

    await world.apply("create", {"value": LONG_V6}, survivors=[{"value": LONG_V6}])

    assert world.values() == [SHORT_V6]


@pytest.mark.parametrize("driver", DRIVERS)
async def test_txt_is_compared_exactly(monkeypatch: pytest.MonkeyPatch, driver: str) -> None:
    world = _World(monkeypatch, driver, "TXT")
    held = ["token=abc."] if driver == "azure_dns" else ['"token=abc."']
    if driver == "azure_dns":
        world.cloud.entries = [{"value": held}]
    else:
        world.hold(*held)

    for value in ("Token=abc.", "token=abc"):
        await world.apply("delete", {"value": value}, survivors=[])

    assert world.cloud.writes == 0


async def test_azure_delete_of_a_split_txt_keeps_the_joined_one(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    world = _World(monkeypatch, "azure_dns", "TXT")
    world.cloud.entries = [{"value": ["a", "b"]}, {"value": ["ab"]}]

    await world.apply("delete", {"value": '"a" "b"'}, survivors=[{"value": "ab"}])

    assert world.cloud.entries == [{"value": ["ab"]}]


def _caa(value: str) -> dict[str, object]:
    return {"flags": 0, "tag": "issue", "value": value}


@pytest.mark.parametrize("held", ("CA.Example.NET", "ca.example.net.", '"ca.example.net"'))
async def test_azure_delete_finds_a_caa_in_the_spelling_it_holds(
    monkeypatch: pytest.MonkeyPatch, held: str
) -> None:
    world = _World(monkeypatch, "azure_dns", "CAA")
    world.cloud.entries = [_caa(held), _caa("other.example")]

    await world.apply("delete", {"value": '0 issue "ca.example.net"'}, survivors=[])

    assert world.cloud.entries == [_caa("other.example")]


async def test_azure_deleting_both_spellings_of_a_caa_leaves_neither(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    world = _World(monkeypatch, "azure_dns", "CAA")
    upper, lower = '0 issue "CA.Example.NET"', '0 issue "ca.example.net"'
    world.cloud.entries = [_caa("CA.Example.NET"), _caa("ca.example.net"), _caa("other.example")]

    await world.apply("delete", {"value": upper}, survivors=[{"value": lower}])
    assert _caa("ca.example.net") in world.cloud.entries
    await world.apply("delete", {"value": lower}, survivors=[])

    assert world.cloud.entries == [_caa("other.example")]


@pytest.mark.parametrize("driver", ("route53", "google_dns"))
async def test_emptying_a_zone_finds_the_long_form(
    monkeypatch: pytest.MonkeyPatch, driver: str
) -> None:
    """Both providers refuse to delete a zone that still holds a record."""
    world = _World(monkeypatch, driver, "AAAA")
    world.hold(SHORT_V6)
    server = SimpleNamespace(
        id=uuid.uuid4(), name=driver, credentials_encrypted=encrypt_dict(CREDS[driver])
    )

    await get_driver(driver).apply_zone_change(
        server,
        SimpleNamespace(id=uuid.uuid4(), name=ZONE),
        "delete",
        managed_records=[RecordData(name="host", record_type="AAAA", value=LONG_V6, ttl=TTL)],
    )

    assert world.cloud.gone


# ── Hetzner, when the op carries no resolved set ────────────────────────


@pytest.mark.parametrize("rtype", ("AAAA", "NS", "PTR", "MX", "SRV"))
async def test_hetzner_per_value_delete_names_the_held_spelling(
    monkeypatch: pytest.MonkeyPatch, rtype: str
) -> None:
    typed, held, other = CASES[rtype]
    fake = _FakeClient(
        {
            "get": [_rrset("host", rtype, [held, other])],
            "post": [_FakeResponse(201, _action("remove_rrset_records"))],
        }
    )
    drv = get_driver("hetzner")
    monkeypatch.setattr(type(drv), "_client", lambda self, token: fake)
    change = RecordChange(
        op="delete",
        zone_name=ZONE,
        record=RecordData(name="host", record_type=rtype, ttl=None, **typed),
        target_serial=1,
    )

    await drv._apply_record(SimpleNamespace(id="s"), {"api_token": "t"}, change)

    assert [c["json"] for c in fake.writes()] == [{"records": [{"value": held}]}]


async def test_hetzner_resolved_set_sends_one_spelling_of_each_value(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = _FakeClient({"get": [_NOT_FOUND], "post": [_FakeResponse(201, _action("create_rrset"))]})
    drv = get_driver("hetzner")
    monkeypatch.setattr(type(drv), "_client", lambda self, token: fake)
    change = RecordChange(
        op="create",
        zone_name=ZONE,
        record=RecordData(name="host", record_type="AAAA", value=LONG_V6, ttl=TTL),
        target_serial=1,
        rrset=RRsetData(ttl=TTL, members=(RRsetMember(value=LONG_V6), RRsetMember(value=SHORT_V6))),
    )

    await drv._apply_record(SimpleNamespace(id="s"), {"api_token": "t"}, change)

    assert fake.writes()[0]["json"]["records"] == [{"value": LONG_V6}]


@pytest.mark.parametrize("driver", ["route53", "google_dns"])
@pytest.mark.parametrize(
    ("rtype", "typed", "held"),
    [
        ("TLSA", "3 1 1 " + "AB" * 32, "3 1 1 " + "ab" * 32),
        ("TLSA", "3 1 1 " + "ab" * 32, "3 1 1 " + "AB" * 16 + " " + "AB" * 16),
        ("SSHFP", "4 2 " + "AB" * 32, "4 2 " + "ab" * 32),
    ],
)
async def test_delete_finds_hex_digits_in_another_spelling(
    monkeypatch: pytest.MonkeyPatch, driver: str, rtype: str, typed: str, held: str
) -> None:
    other = held[:-2] + "00"
    world = _World(monkeypatch, driver, rtype)
    world.hold(held, other)

    await world.apply("delete", {"value": typed}, survivors=[])

    assert world.values() == [other]


@pytest.mark.parametrize(
    ("rtype", "a", "b", "same"),
    [
        ("TLSA", "3 1 1 ABCD", "3 1 1 ab cd", True),
        ("DS", "12345 13 2 ABCD", "12345 13 2 abcd", True),
        ("TLSA", "3 1 1 abcd", "3 1 2 abcd", False),
        ("SSHFP", "4 2 abcd", "4 2 abce", False),
    ],
)
def test_hex_values_compare_by_their_digits(rtype: str, a: str, b: str, same: bool) -> None:
    assert (rdata_key(rtype, a, ZONE) == rdata_key(rtype, b, ZONE)) is same
