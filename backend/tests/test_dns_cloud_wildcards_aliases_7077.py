"""Route 53 wildcard names (#7077), records SpatiumDDI may not delete (#7082),
and adds that replaced an alias at Route 53 or Azure DNS (#7079).

The two providers are in-memory stand-ins that behave as the real APIs do where
it matters here: Route 53 returns names escaped, refuses a DELETE that does not
repeat the set exactly, and keeps alias and routing-policy sets apart; an Azure
alias set has a ``target_resource`` and no records.
"""

from __future__ import annotations

import re
import uuid
from types import SimpleNamespace
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.crypto import encrypt_dict
from app.core.security import create_access_token, hash_password
from app.drivers.dns._cloud_base import CloudDNSError
from app.drivers.dns.azuredns import AzureDNSDriver
from app.drivers.dns.base import RecordChange, RecordData
from app.drivers.dns.route53 import Route53DNSDriver
from app.models.auth import User
from app.models.dns import DNSRecord, DNSRecordOp, DNSServer, DNSServerGroup, DNSZone

ZONE = "example.test."
LB = "lb-1.elb.amazonaws.com."


def _wire_name(name: str) -> str:
    """A name as Route 53 returns it: lower case, others as octal escapes."""
    plain = re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), name.lower())
    out = "".join(c if re.match(r"[a-z0-9\-_.]", c) else f"\\{ord(c):03o}" for c in plain)
    return out if out.endswith(".") else out + "."


class _Refused(Exception):
    def __init__(self, message: str) -> None:
        super().__init__(f"InvalidChangeBatch: {message}")
        self.response = {"Error": {"Code": "InvalidChangeBatch", "Message": message}}


class FakeRoute53:
    """Argument names are boto3's."""

    def __init__(self, zone: str = ZONE) -> None:
        self.zone = zone
        self.sets: dict[tuple[str, str, str], dict[str, Any]] = {}
        self.writes = 0
        self.zone_deleted = False

    def put(
        self,
        name: str,
        rtype: str,
        *values: str,
        alias: str | None = None,
        setid: str | None = None,
        weight: int | None = None,
        ttl: int = 300,
    ) -> None:
        wire = _wire_name(name)
        rrset: dict[str, Any] = {"Name": wire, "Type": rtype}
        if alias:
            rrset["AliasTarget"] = {
                "HostedZoneId": "ZLB",
                "DNSName": _wire_name(alias),
                "EvaluateTargetHealth": False,
            }
        else:
            rrset["TTL"] = ttl
            rrset["ResourceRecords"] = [{"Value": v} for v in values]
        if setid:
            rrset["SetIdentifier"] = setid
            rrset["Weight"] = weight or 1
        self.sets[(wire, rtype, setid or "")] = rrset

    def values(self, name: str, rtype: str = "A") -> list[str]:
        out: list[str] = []
        for (n, t, _), rrset in self.sets.items():
            if n == _wire_name(name) and t == rtype:
                if "AliasTarget" in rrset:
                    out.append("alias:" + rrset["AliasTarget"]["DNSName"])
                out.extend(r["Value"] for r in rrset.get("ResourceRecords", []))
        return sorted(out)

    # ── API ──
    def list_hosted_zones_by_name(self, **_kw: Any) -> dict[str, Any]:
        zones = (
            [] if self.zone_deleted else [{"Id": "/hostedzone/Z1", "Name": _wire_name(self.zone)}]
        )
        return {"HostedZones": zones, "IsTruncated": False}

    @staticmethod
    def _order(key: tuple[str, str, str]) -> tuple[Any, ...]:
        return (key[0].rstrip(".").split(".")[::-1], key[1], key[2])

    def list_resource_record_sets(
        self,
        HostedZoneId: str,  # noqa: N803
        MaxItems: str = "300",  # noqa: N803
        StartRecordName: str | None = None,  # noqa: N803
        StartRecordType: str | None = None,  # noqa: N803
        StartRecordIdentifier: str | None = None,  # noqa: N803
    ) -> dict[str, Any]:
        keys = sorted(self.sets, key=self._order)
        if StartRecordName:
            start = (
                _wire_name(StartRecordName),
                StartRecordType or "",
                StartRecordIdentifier or "",
            )
            keys = [k for k in keys if self._order(k) >= self._order(start)]
        page, rest = keys[: int(MaxItems)], keys[int(MaxItems) :]
        resp: dict[str, Any] = {
            "ResourceRecordSets": [dict(self.sets[k]) for k in page],
            "IsTruncated": bool(rest),
        }
        if rest:
            resp["NextRecordName"], resp["NextRecordType"] = rest[0][0], rest[0][1]
            if rest[0][2]:
                resp["NextRecordIdentifier"] = rest[0][2]
        return resp

    def change_resource_record_sets(
        self,
        HostedZoneId: str,  # noqa: N803
        ChangeBatch: dict[str, Any],  # noqa: N803
    ) -> dict[str, Any]:
        for change in ChangeBatch["Changes"]:
            rrset = dict(change["ResourceRecordSet"])
            rrset["Name"] = _wire_name(rrset["Name"])
            name, rtype = rrset["Name"], rrset["Type"]
            key = (name, rtype, rrset.get("SetIdentifier", ""))
            if change["Action"] == "DELETE":
                if self.sets.get(key) != rrset:
                    raise _Refused("the values do not match the record set")
                del self.sets[key]
            else:
                for n, t, sid in self.sets:
                    if n != name:
                        continue
                    if t == rtype and bool(sid) != bool(key[2]):
                        raise _Refused("a routing-policy set exists at this name")
                    if t != rtype and "CNAME" in (t, rtype):
                        raise _Refused("CNAME cannot be beside other records")
                self.sets[key] = rrset
            self.writes += 1
        return {}

    def delete_hosted_zone(self, Id: str) -> dict[str, Any]:  # noqa: N803
        if any(t not in ("NS", "SOA") for _, t, _ in self.sets):
            raise RuntimeError("HostedZoneNotEmpty")
        self.zone_deleted = True
        return {}


class _NotFound(Exception):
    pass


class FakeAzureRecordSets:
    def __init__(self) -> None:
        self.sets: dict[tuple[str, str], Any] = {}
        self.writes = 0

    def alias(self, name: str, rtype: str) -> None:
        self.sets[(name, rtype)] = SimpleNamespace(
            ttl=3600, target_resource=SimpleNamespace(id="/subscriptions/s/publicIPAddresses/ip")
        )

    def get(self, _rg: str, _zone: str, name: str, rtype: str) -> Any:
        if (name, rtype) not in self.sets:
            return None
        return self.sets[(name, rtype)]

    def create_or_update(
        self, _rg: str, _zone: str, name: str, rtype: str, params: dict[str, Any]
    ) -> None:
        self.writes += 1
        fields: dict[str, Any] = {}
        for key, value in params.items():
            if key == "cname_record":
                fields[key] = SimpleNamespace(**value)
            elif isinstance(value, list):
                fields[key] = [SimpleNamespace(**v) for v in value]
            else:
                fields[key] = value
        # As the service answers for an ordinary set: an empty targetResource.
        self.sets[(name, rtype)] = SimpleNamespace(
            target_resource=SimpleNamespace(id=None), **fields
        )

    def delete(self, _rg: str, _zone: str, name: str, rtype: str) -> None:
        self.writes += 1
        self.sets.pop((name, rtype), None)


R53_CREDS = {"access_key_id": "a", "secret_access_key": "s"}
AZ_CREDS = {
    "tenant_id": "t",
    "client_id": "c",
    "client_secret": "s",
    "subscription_id": "sub",
    "resource_group": "rg",
}


def _change(op: str, name: str, value: str, rtype: str = "A") -> RecordChange:
    return RecordChange(
        op=op,  # type: ignore[arg-type]
        zone_name=ZONE,
        record=RecordData(name=name, record_type=rtype, value=value, ttl=300),
        target_serial=1,
    )


@pytest.fixture
def aws(monkeypatch: pytest.MonkeyPatch) -> FakeRoute53:
    fake = FakeRoute53()
    monkeypatch.setattr(Route53DNSDriver, "_client", lambda _s, _c: fake)
    return fake


async def _r53(op: str, name: str, value: str, rtype: str = "A") -> None:
    await Route53DNSDriver()._apply_record(
        SimpleNamespace(id="s"), R53_CREDS, _change(op, name, value, rtype)
    )


# ── #7077: names come back escaped ──────────────────────────────────────────


@pytest.mark.asyncio
@pytest.mark.parametrize("name", ["*", "*.sub", "0/26", "web"])
async def test_add_add_delete_delete_at_any_name(aws: FakeRoute53, name: str) -> None:
    fqdn = f"{name}.{ZONE}"
    await _r53("create", name, "192.0.2.10")
    await _r53("create", name, "192.0.2.11")
    assert aws.values(fqdn) == ["192.0.2.10", "192.0.2.11"]
    await _r53("delete", name, "192.0.2.10")
    assert aws.values(fqdn) == ["192.0.2.11"]
    await _r53("delete", name, "192.0.2.11")
    assert aws.values(fqdn) == []


@pytest.mark.asyncio
async def test_reads_return_the_wildcard_as_a_star(aws: FakeRoute53) -> None:
    aws.put("*." + ZONE, "A", "192.0.2.10")
    aws.put("*.sub." + ZONE, "CNAME", "web.example.test.")
    aws.put("web." + ZONE, "A", "192.0.2.1")
    records = await Route53DNSDriver()._list_zone_records(SimpleNamespace(), R53_CREDS, ZONE)
    assert sorted(r.name for r in records) == ["*", "*.sub", "web"]


@pytest.mark.asyncio
async def test_escaped_zone_name_is_found(aws: FakeRoute53) -> None:
    aws.zone = "0/26.2.0.192.in-addr.arpa."
    zone_id = await Route53DNSDriver()._resolve_zone_id(aws, "0/26.2.0.192.in-addr.arpa.")
    assert zone_id == "Z1"


@pytest.mark.asyncio
async def test_zone_with_a_wildcard_can_be_deleted(aws: FakeRoute53) -> None:
    aws.put("*." + ZONE, "A", "192.0.2.10")
    aws.put("web." + ZONE, "A", "192.0.2.1")
    await Route53DNSDriver()._apply_zone(
        SimpleNamespace(id="s"),
        R53_CREDS,
        SimpleNamespace(name=ZONE),
        "delete",
        managed_records=[
            RecordData(name="*", record_type="A", value="192.0.2.10", ttl=300),
            RecordData(name="web", record_type="A", value="192.0.2.1", ttl=300),
        ],
    )
    assert aws.zone_deleted


# ── #7079 / #7082 at the driver ─────────────────────────────────────────────


@pytest.mark.asyncio
@pytest.mark.parametrize("op", ["create", "update"])
async def test_a_write_never_replaces_an_alias(aws: FakeRoute53, op: str) -> None:
    aws.put("www." + ZONE, "A", alias=LB)
    with pytest.raises(CloudDNSError, match="alias"):
        await _r53(op, "www", "192.0.2.10")
    assert aws.values("www." + ZONE) == ["alias:" + LB]


@pytest.mark.asyncio
async def test_a_cname_alias_is_not_replaced(aws: FakeRoute53) -> None:
    aws.put("cdn." + ZONE, "CNAME", alias=LB)
    with pytest.raises(CloudDNSError, match="alias"):
        await _r53("create", "cdn", "other.example.test.", "CNAME")
    assert aws.values("cdn." + ZONE, "CNAME") == ["alias:" + LB]


@pytest.mark.asyncio
async def test_aaaa_beside_an_a_alias_is_added(aws: FakeRoute53) -> None:
    aws.put("www." + ZONE, "A", alias=LB)
    await _r53("create", "www", "2001:db8::1", "AAAA")
    assert aws.values("www." + ZONE, "AAAA") == ["2001:db8::1"]
    await _r53("delete", "www", "2001:db8::1", "AAAA")
    assert aws.values("www." + ZONE) == ["alias:" + LB]


@pytest.mark.asyncio
async def test_alias_value_already_there_is_a_noop(aws: FakeRoute53) -> None:
    """A Sync push or a restore of the alias row writes nothing and succeeds."""
    aws.put("www." + ZONE, "A", alias=LB)
    await _r53("create", "www", LB)
    assert aws.writes == 0


@pytest.mark.asyncio
async def test_delete_of_the_alias_is_refused(aws: FakeRoute53) -> None:
    aws.put("www." + ZONE, "A", alias=LB)
    with pytest.raises(CloudDNSError, match="alias"):
        await _r53("delete", "www", LB)
    assert aws.values("www." + ZONE) == ["alias:" + LB]


@pytest.mark.asyncio
async def test_delete_of_a_value_that_was_never_published_is_a_noop(aws: FakeRoute53) -> None:
    """The row of a refused add can still be deleted."""
    aws.put("www." + ZONE, "A", alias=LB)
    await _r53("delete", "www", "192.0.2.10")
    assert aws.writes == 0
    assert aws.values("www." + ZONE) == ["alias:" + LB]


@pytest.mark.asyncio
@pytest.mark.parametrize("value", ["192.0.2.1", "192.0.2.2"])
async def test_delete_of_any_weighted_record_is_refused(aws: FakeRoute53, value: str) -> None:
    aws.put("app." + ZONE, "A", "192.0.2.1", setid="one", weight=90)
    aws.put("app." + ZONE, "A", "192.0.2.2", setid="two", weight=10)
    with pytest.raises(CloudDNSError, match="routing-policy"):
        await _r53("delete", "app", value)
    assert aws.values("app." + ZONE) == ["192.0.2.1", "192.0.2.2"]


@pytest.mark.asyncio
async def test_add_at_a_weighted_name(aws: FakeRoute53) -> None:
    aws.put("app." + ZONE, "A", "192.0.2.1", setid="one")
    aws.put("app." + ZONE, "A", "192.0.2.2", setid="two")
    await _r53("create", "app", "192.0.2.2")  # already answered
    with pytest.raises(CloudDNSError, match="routing-policy"):
        await _r53("create", "app", "192.0.2.3")
    assert aws.writes == 0


# ── #7079 at Azure DNS ──────────────────────────────────────────────────────


@pytest.fixture
def azure(monkeypatch: pytest.MonkeyPatch) -> FakeAzureRecordSets:
    fake = FakeAzureRecordSets()
    monkeypatch.setattr(AzureDNSDriver, "_client", lambda _s, _c: SimpleNamespace(record_sets=fake))
    return fake


async def _az(op: str, name: str, value: str, rtype: str = "A") -> None:
    await AzureDNSDriver()._apply_record(
        SimpleNamespace(id="s"), AZ_CREDS, _change(op, name, value, rtype)
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("op", ["create", "update"])
@pytest.mark.parametrize("rtype,value", [("A", "192.0.2.10"), ("CNAME", "other.example.test.")])
async def test_azure_alias_is_not_replaced(
    azure: FakeAzureRecordSets, op: str, rtype: str, value: str
) -> None:
    azure.alias("www", rtype)
    with pytest.raises(CloudDNSError, match="alias of an Azure resource"):
        await _az(op, "www", value, rtype)
    assert azure.writes == 0


@pytest.mark.asyncio
async def test_azure_delete_of_a_refused_cname_row_leaves_the_alias(
    azure: FakeAzureRecordSets,
) -> None:
    azure.alias("www", "CNAME")
    await _az("delete", "www", "other.example.test.", "CNAME")
    assert ("www", "CNAME") in azure.sets


@pytest.mark.asyncio
async def test_azure_ordinary_records_and_the_other_type_are_unchanged(
    azure: FakeAzureRecordSets,
) -> None:
    azure.alias("www", "A")
    await _az("create", "www", "2001:db8::1", "AAAA")
    await _az("create", "web", "192.0.2.1")
    await _az("create", "web", "192.0.2.2")
    await _az("update", "web", "192.0.2.3")
    assert [r.ipv4_address for r in azure.sets[("web", "A")].a_records] == ["192.0.2.3"]
    await _az("create", "c", "a.example.test.", "CNAME")
    await _az("delete", "c", "a.example.test.", "CNAME")
    assert ("c", "CNAME") not in azure.sets
    assert ("www", "AAAA") in azure.sets


# ── Through the REST API ────────────────────────────────────────────────────


class Site:
    def __init__(
        self,
        client: AsyncClient,
        db: AsyncSession,
        headers: dict[str, str],
        group_id: uuid.UUID,
        zone_id: uuid.UUID,
    ) -> None:
        self.client, self.db, self.headers = client, db, headers
        self.group_id, self.zone_id = group_id, zone_id
        self.base = f"/api/v1/dns/groups/{group_id}/zones/{zone_id}"

    async def add(self, name: str, value: str, rtype: str = "A") -> dict[str, Any]:
        resp = await self.client.post(
            f"{self.base}/records",
            headers=self.headers,
            json={"name": name, "record_type": rtype, "value": value},
        )
        assert resp.status_code == 201, resp.text
        return dict(resp.json())

    async def sync(self, apply: bool = True) -> dict[str, Any]:
        resp = await self.client.post(
            f"{self.base}/sync-with-server", headers=self.headers, json={"apply": apply}
        )
        assert resp.status_code == 200, resp.text
        return dict(resp.json())

    async def delete(self, record_id: str, permanent: bool = False) -> Any:
        query = "?permanent=true" if permanent else ""
        return await self.client.delete(
            f"{self.base}/records/{record_id}{query}", headers=self.headers
        )

    async def rows(self) -> dict[tuple[str, str, str], str]:
        found = await self.db.execute(
            select(DNSRecord.name, DNSRecord.record_type, DNSRecord.value, DNSRecord.id)
            .where(DNSRecord.zone_id == self.zone_id)
            .execution_options(populate_existing=True)
        )
        return {(n, t, v): str(i) for n, t, v, i in found.all()}


@pytest.fixture
async def site(client: AsyncClient, db_session: AsyncSession, aws: FakeRoute53) -> Site:
    group = DNSServerGroup(name=f"g-{uuid.uuid4().hex[:6]}")
    db_session.add(group)
    await db_session.flush()
    server = DNSServer(
        group_id=group.id,
        driver="route53",
        host="provider.invalid",
        name=f"srv-{uuid.uuid4().hex[:6]}",
        is_primary=True,
        is_enabled=True,
        credentials_encrypted=encrypt_dict(R53_CREDS),
    )
    zone = DNSZone(
        group_id=group.id,
        name=ZONE,
        zone_type="primary",
        kind="forward",
        primary_ns="ns1.example.test.",
        admin_email="admin.example.test.",
    )
    user = User(
        username=f"u-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.test",
        display_name="Admin",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    db_session.add_all([server, zone, user])
    await db_session.commit()
    headers = {"Authorization": f"Bearer {create_access_token(str(user.id))}"}
    return Site(client, db_session, headers, group.id, zone.id)


def _provider_records(aws: FakeRoute53) -> None:
    aws.put("cdn." + ZONE, "A", alias=LB)
    aws.put("app." + ZONE, "A", "192.0.2.1", setid="one", weight=90)
    aws.put("app." + ZONE, "A", "192.0.2.2", setid="two", weight=10)
    aws.put("web." + ZONE, "A", "192.0.2.5")


@pytest.mark.asyncio
@pytest.mark.parametrize("permanent", [False, True])
async def test_refused_delete_keeps_the_record(
    site: Site, aws: FakeRoute53, permanent: bool
) -> None:
    _provider_records(aws)
    await site.sync()
    rows = await site.rows()
    for key, words in (
        (("cdn", "A", LB), "alias"),
        (("app", "A", "192.0.2.2"), "routing-policy"),
    ):
        resp = await site.delete(rows[key], permanent)
        assert resp.status_code == 422, resp.text
        assert words in resp.json()["detail"]
    assert set(await site.rows()) == set(rows)
    # An ordinary record goes as before.
    resp = await site.delete(rows[("web", "A", "192.0.2.5")], permanent)
    assert resp.status_code == 204, resp.text
    assert aws.values("web." + ZONE) == []
    assert aws.values("cdn." + ZONE) == ["alias:" + LB]


@pytest.mark.asyncio
@pytest.mark.parametrize("permanent", [False, True])
async def test_bulk_delete_skips_the_refused_records(
    site: Site, aws: FakeRoute53, permanent: bool
) -> None:
    _provider_records(aws)
    await site.sync()
    rows = await site.rows()
    query = "?permanent=true" if permanent else ""
    resp = await site.client.post(
        f"{site.base}/records/bulk-delete{query}",
        headers=site.headers,
        json={"record_ids": list(rows.values())},
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["deleted"] == 1
    assert len(body["skipped"]) == 3
    assert body["provider_warning"] is None
    assert ("web", "A", "192.0.2.5") not in await site.rows()
    assert len(await site.rows()) == 3


@pytest.mark.asyncio
async def test_an_edit_of_an_alias_row_is_refused(site: Site, aws: FakeRoute53) -> None:
    _provider_records(aws)
    await site.sync()
    rows = await site.rows()
    resp = await site.client.put(
        f"{site.base}/records/{rows[('cdn', 'A', LB)]}",
        headers=site.headers,
        json={"name": "cdn2"},
    )
    assert resp.status_code == 422, resp.text
    assert set(await site.rows()) == set(rows)
    # A Save that changes nothing is not an edit.
    resp = await site.client.put(
        f"{site.base}/records/{rows[('cdn', 'A', LB)]}",
        headers=site.headers,
        json={"name": "cdn", "value": LB, "ttl": None},
    )
    assert resp.status_code == 200, resp.text
    resp = await site.client.put(
        f"{site.base}/records/{rows[('web', 'A', '192.0.2.5')]}",
        headers=site.headers,
        json={"value": "192.0.2.6"},
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["provider_warning"] is None
    assert aws.values("web." + ZONE) == ["192.0.2.6"]


@pytest.mark.asyncio
async def test_add_at_an_alias_warns_and_keeps_it(site: Site, aws: FakeRoute53) -> None:
    aws.put("www." + ZONE, "A", alias=LB)
    record = await site.add("www", "192.0.2.10")
    assert "alias" in record["provider_warning"]
    assert aws.values("www." + ZONE) == ["alias:" + LB]
    assert (await site.delete(record["id"])).status_code == 204
    assert aws.values("www." + ZONE) == ["alias:" + LB]


@pytest.mark.asyncio
async def test_ipam_address_at_an_alias_is_saved_and_the_alias_stays(
    site: Site, aws: FakeRoute53
) -> None:
    aws.put("shop." + ZONE, "A", alias=LB)
    post = site.client.post
    space = await post("/api/v1/ipam/spaces", headers=site.headers, json={"name": "s7079"})
    assert space.status_code == 201, space.text
    block = await post(
        "/api/v1/ipam/blocks",
        headers=site.headers,
        json={"space_id": space.json()["id"], "network": "10.97.0.0/16", "name": "b"},
    )
    assert block.status_code == 201, block.text
    subnet = await post(
        "/api/v1/ipam/subnets",
        headers=site.headers,
        json={
            "space_id": space.json()["id"],
            "block_id": block.json()["id"],
            "network": "10.97.5.0/24",
            "skip_reverse_zone": True,
            "dns_group_id": str(site.group_id),
            "dns_zone_id": str(site.zone_id),
        },
    )
    assert subnet.status_code == 201, subnet.text
    address = await post(
        f"/api/v1/ipam/subnets/{subnet.json()['id']}/addresses",
        headers=site.headers,
        json={"address": "10.97.5.10", "hostname": "shop", "force": True},
    )
    assert address.status_code == 201, address.text
    assert aws.values("shop." + ZONE) == ["alias:" + LB]
    ops = await site.db.execute(select(DNSRecordOp.last_error).where(DNSRecordOp.zone_name == ZONE))
    assert any("alias" in (e or "") for e in ops.scalars().all())


# ── Rows an older release stored escaped ────────────────────────────────────


async def _stored(site: Site, name: str, rtype: str, value: str) -> None:
    site.db.add(
        DNSRecord(
            zone_id=site.zone_id,
            name=name,
            fqdn=f"{name}.{ZONE.rstrip('.')}",
            record_type=rtype,
            value=value,
        )
    )
    await site.db.commit()


@pytest.mark.asyncio
async def test_sync_repairs_escaped_names(site: Site, aws: FakeRoute53) -> None:
    aws.put("*." + ZONE, "A", "192.0.2.11")
    aws.put("*.sub." + ZONE, "TXT", '"hello"')
    # What 1.1.1 left: a duplicate beside the row made here, and a row with no twin.
    await _stored(site, "*", "A", "192.0.2.11")
    await _stored(site, "\\052", "A", "192.0.2.11")
    await _stored(site, "\\052.sub", "TXT", '"hello"')

    preview = await site.sync(apply=False)
    assert preview["imported"] == 0
    assert preview["push_candidates"] == 0
    assert ("\\052", "A", "192.0.2.11") in await site.rows()

    done = await site.sync()
    assert done["imported"] == 0
    assert set(await site.rows()) == {("*", "A", "192.0.2.11"), ("*.sub", "TXT", '"hello"')}
    assert aws.writes == 0

    again = await site.sync()
    assert again["imported"] == 0
    assert again["push_candidates"] == 0
