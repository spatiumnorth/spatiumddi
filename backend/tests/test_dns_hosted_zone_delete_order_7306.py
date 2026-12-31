"""A refused zone delete at Route 53 and Google removes nothing (#7306).

Both refuse to delete a zone that holds records, so SpatiumDDI takes its own
out first. What would stop the delete is now looked for before that.
"""

from __future__ import annotations

from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.crypto import encrypt_dict
from app.drivers.dns import get_driver
from app.drivers.dns._cloud_base import CloudDNSError
from app.drivers.dns.base import RecordData
from app.models.dns import DNSRecord, DNSServer, DNSServerGroup, DNSZone
from app.services.dns.zone_purge import purge_trashed_zone

from .dns_hosted_stand_ins import FakeGoogle, install
from .test_dns_hosted_existing_zone_7080 import ZONE, _headers, _server, _zone_row

HOSTED = ("route53", "google_dns")
CREDS = {
    "route53": {"access_key_id": "k", "secret_access_key": "s"},
    "google_dns": {"project_id": "p", "service_account_json": "{}"},
}
OURS = [
    RecordData(name="www", record_type="A", value="192.0.2.80"),
    RecordData(name="mail", record_type="A", value="192.0.2.25"),
    RecordData(name="@", record_type="MX", value="mail.example.com.", priority=10),
    RecordData(name="@", record_type="TXT", value='"v=spf1 -all"'),
]
RECORDS = [
    ("@", "NS", "ns1.provider.invalid."),
    ("@", "SOA", "ns1.provider.invalid. h.example. 1 2 3 4 5"),
    ("www", "A", "192.0.2.80"),
    ("mail", "A", "192.0.2.25"),
    ("@", "MX", "10 mail.example.com."),
    ("@", "TXT", '"v=spf1 -all"'),
]


class _AwsError(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.response = {"Error": {"Code": code, "Message": code}}


class FakeRoute53:
    """One hosted zone; ``rrsets`` is keyed by (name, type)."""

    def __init__(self) -> None:
        self.rrsets: dict[tuple[str, str], dict[str, Any]] = {}
        self.deleted = False
        self.signing = "NOT_SIGNING"
        self.delete_error: str | None = None
        for name, rtype, value in RECORDS:
            self.add(name, rtype, value)

    def add(self, name: str, rtype: str, value: str, **extra: Any) -> None:
        owner = ZONE if name == "@" else f"{name}.{ZONE}"
        rrset = self.rrsets.setdefault(
            (owner, rtype), {"Name": owner, "Type": rtype, "TTL": 300, "ResourceRecords": []}
        )
        rrset["ResourceRecords"].append({"Value": value})
        rrset.update(extra)

    def held(self) -> set[tuple[str, str, str]]:
        return {
            (name, rtype, str(v))
            for (name, rtype), r in self.rrsets.items()
            for v in [x["Value"] for x in r.get("ResourceRecords", [])]
            or [r["AliasTarget"]["DNSName"]]
        }

    def list_hosted_zones_by_name(self, **_: Any) -> dict[str, Any]:
        zones = [] if self.deleted else [{"Id": "/hostedzone/Z1", "Name": ZONE}]
        return {"HostedZones": zones}

    def list_resource_record_sets(self, **_: Any) -> dict[str, Any]:
        return {"ResourceRecordSets": list(self.rrsets.values())}

    def change_resource_record_sets(
        self,
        HostedZoneId: str,  # noqa: N803 - boto3's names
        ChangeBatch: Any,  # noqa: N803
    ) -> None:
        for change in ChangeBatch["Changes"]:
            rrset = change["ResourceRecordSet"]
            key = (rrset["Name"], rrset["Type"])
            if change["Action"] == "DELETE":
                del self.rrsets[key]
            else:
                self.rrsets[key] = rrset

    def get_dnssec(self, HostedZoneId: str) -> dict[str, Any]:  # noqa: N803
        return {"Status": {"ServeSignature": self.signing}}

    def delete_hosted_zone(self, Id: str) -> None:  # noqa: N803
        if self.delete_error:
            raise _AwsError(self.delete_error)
        if any(rtype not in ("NS", "SOA") or name != ZONE for name, rtype in self.rrsets):
            raise _AwsError("HostedZoneNotEmpty")
        self.deleted = True


class _World:
    """The one live zone at either provider, with what SpatiumDDI published."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, driver: str) -> None:
        self.driver = driver
        self.delete_error: str | None = None
        if driver == "route53":
            self.aws = FakeRoute53()
            monkeypatch.setattr(type(get_driver(driver)), "_client", lambda s, creds: self.aws)
            return
        cloud: FakeGoogle = install(monkeypatch, driver)
        self.cloud = cloud
        self.zone = cloud.add_zone("example-com", ZONE)
        for name, rtype, value in RECORDS:
            self.zone.record(name, rtype, value)

        def delete() -> None:
            from google.api_core.exceptions import FailedPrecondition

            if self.delete_error:
                raise FailedPrecondition(self.delete_error)
            apex = {(ZONE, "NS"), (ZONE, "SOA")}
            if any((r.name, r.record_type) not in apex for r in self.zone.rrsets):
                raise FailedPrecondition("containerNotEmpty")
            cloud.zones.remove(self.zone)

        self.zone.delete = delete

    def add(self, name: str, rtype: str, value: str) -> None:
        if self.driver == "route53":
            self.aws.add(name, rtype, value)
        else:
            self.zone.record(name, rtype, value)

    def refuse_delete(self, reason: str) -> None:
        if self.driver == "route53":
            self.aws.delete_error = reason
        else:
            self.delete_error = reason

    def held(self) -> set[tuple[str, str, str]]:
        return self.aws.held() if self.driver == "route53" else self.zone.values()

    def gone(self) -> bool:
        return self.aws.deleted if self.driver == "route53" else not self.cloud.zones


async def _delete(driver: str, managed: list[RecordData] | None = OURS) -> None:
    server = _server("google_dns")
    server.driver = driver
    server.credentials_encrypted = encrypt_dict(CREDS[driver])
    await get_driver(driver).apply_zone_change(
        server, _zone_row(), "delete", managed_records=managed
    )


@pytest.mark.parametrize("driver", HOSTED)
@pytest.mark.parametrize(
    "name,rtype,value",
    [
        ("owner", "TXT", '"made in the console"'),
        ("www", "A", "198.51.100.9"),  # a second value beside one of ours
        ("child", "NS", "ns.elsewhere.invalid."),  # a delegation is not the apex NS
    ],
)
async def test_a_refused_delete_removes_nothing(
    monkeypatch: pytest.MonkeyPatch, driver: str, name: str, rtype: str, value: str
) -> None:
    world = _World(monkeypatch, driver)
    world.add(name, rtype, value)
    before = world.held()
    with pytest.raises(CloudDNSError) as caught:
        await _delete(driver)
    assert world.held() == before
    assert f"{name}.{ZONE} {rtype}" in str(caught.value)


@pytest.mark.parametrize("record_set", [{"SetIdentifier": "blue", "Weight": 10}, "alias"])
async def test_route53_alias_or_weighted_record_of_others_removes_nothing(
    monkeypatch: pytest.MonkeyPatch, record_set: Any
) -> None:
    world = _World(monkeypatch, "route53")
    if record_set == "alias":
        world.aws.rrsets[(f"cdn.{ZONE}", "A")] = {
            "Name": f"cdn.{ZONE}",
            "Type": "A",
            "AliasTarget": {"DNSName": "d1.cloudfront.invalid.", "HostedZoneId": "Z2"},
        }
    else:
        world.aws.add("cdn", "A", "198.51.100.9", **record_set)
    before = world.held()
    with pytest.raises(CloudDNSError, match=f"cdn.{ZONE} A"):
        await _delete("route53")
    assert world.held() == before


@pytest.mark.parametrize("driver", HOSTED)
async def test_a_zone_holding_only_our_records_is_deleted(
    monkeypatch: pytest.MonkeyPatch, driver: str
) -> None:
    """Control: our records and the provider's own NS and SOA."""
    world = _World(monkeypatch, driver)
    await _delete(driver)
    assert world.gone()


@pytest.mark.parametrize("driver", HOSTED)
async def test_a_delete_failing_after_the_records_went_says_so(
    monkeypatch: pytest.MonkeyPatch, driver: str
) -> None:
    world = _World(monkeypatch, driver)
    world.refuse_delete("PriorRequestNotComplete")
    with pytest.raises(CloudDNSError) as caught:
        await _delete(driver)
    assert "PriorRequestNotComplete" in str(caught.value)
    assert "had already been removed" in str(caught.value)
    assert "Sync with Servers" in str(caught.value)


@pytest.mark.parametrize("driver", HOSTED)
async def test_a_delete_failing_with_nothing_removed_does_not_say_so(
    monkeypatch: pytest.MonkeyPatch, driver: str
) -> None:
    """Control: an empty zone."""
    world = _World(monkeypatch, driver)
    await _delete(driver)  # empties and deletes
    if driver == "google_dns":
        world.cloud.zones.append(world.zone)
    else:
        world.aws.deleted = False
    world.refuse_delete("PriorRequestNotComplete")
    with pytest.raises(CloudDNSError) as caught:
        await _delete(driver)
    assert "had already been removed" not in str(caught.value)


async def test_route53_signed_zone_is_refused_before_anything_goes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    world = _World(monkeypatch, "route53")
    world.aws.signing = "SIGNING"
    before = world.held()
    with pytest.raises(CloudDNSError, match="DNSSEC signing"):
        await _delete("route53")
    assert world.held() == before


async def test_route53_unreadable_dnssec_status_does_not_stop_the_delete(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    world = _World(monkeypatch, "route53")

    def denied(**_: Any) -> None:
        raise _AwsError("AccessDenied")

    world.aws.get_dnssec = denied  # type: ignore[method-assign]
    await _delete("route53")
    assert world.gone()


@pytest.mark.parametrize("driver", HOSTED)
async def test_delete_permanently_and_the_purge_leave_a_refused_zone(
    db_session: AsyncSession, client: AsyncClient, monkeypatch: pytest.MonkeyPatch, driver: str
) -> None:
    world = _World(monkeypatch, driver)
    world.add("owner", "TXT", '"made in the console"')
    before = world.held()
    h = await _headers(db_session)
    group = DNSServerGroup(name=f"g7306-{driver}")
    db_session.add(group)
    await db_session.flush()
    db_session.add(
        DNSServer(
            group_id=group.id,
            name=f"s7306-{driver}",
            driver=driver,
            host=driver,
            port=443,
            is_primary=True,
            is_enabled=True,
            credentials_encrypted=encrypt_dict(CREDS[driver]),
        )
    )
    zone = DNSZone(group_id=group.id, name=ZONE, zone_type="primary", kind="forward")
    db_session.add(zone)
    await db_session.flush()
    for r in OURS:
        db_session.add(
            DNSRecord(
                zone_id=zone.id,
                name=r.name,
                fqdn=ZONE if r.name == "@" else f"{r.name}.{ZONE}",
                record_type=r.record_type,
                value=r.value,
                priority=r.priority,
            )
        )
    await db_session.commit()
    gid, zid = group.id, zone.id

    r = await client.delete(f"/api/v1/dns/groups/{gid}/zones/{zid}", headers=h)
    assert r.status_code == 204, r.text
    r = await client.delete(f"/api/v1/admin/trash/dns_zone/{zid}", headers=h)
    assert r.status_code == 502, r.text
    assert f"owner.{ZONE} TXT" in r.json()["detail"]
    assert world.held() == before

    await db_session.rollback()  # the request's session is this one
    row = await db_session.scalar(
        select(DNSZone)
        .where(DNSZone.id == zid)
        .execution_options(include_deleted=True, populate_existing=True)
    )
    assert row is not None
    with pytest.raises(Exception, match="does not manage"):
        await purge_trashed_zone(db_session, row)
    await db_session.rollback()
    assert world.held() == before


async def test_route53_listing_ends_when_no_next_page_is_named(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The delete now reads the whole zone first, so that read has to end."""
    world = _World(monkeypatch, "route53")
    reads: list[int] = []

    def truncated(**_: Any) -> dict[str, Any]:
        reads.append(1)
        if len(reads) > 3:
            raise AssertionError("the same page was read again and again")
        return {"ResourceRecordSets": [], "IsTruncated": True}

    world.aws.list_resource_record_sets = truncated  # type: ignore[method-assign]
    server = _server("google_dns")
    server.driver = "route53"
    server.credentials_encrypted = encrypt_dict(CREDS["route53"])
    assert await get_driver("route53").pull_zone_records(server, ZONE) == []
    assert len(reads) == 1
