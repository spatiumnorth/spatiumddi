"""#7083 — a change that had to wait must not undo a newer one.

The providers are in memory: the product's own DigitalOcean (one write per
value), Cloudflare, Route 53 and Technitium API drivers run against fake
clients that hold the zone's records, Windows DNS against a model of what its
writes do. Each can be made unreachable. No network.

Every test ends the same way: the provider serves what SpatiumDDI lists.
"""

from __future__ import annotations

import asyncio
import itertools
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.core.crypto import encrypt_dict
from app.drivers.dns.base import RecordChangeResult
from app.drivers.dns.cloudflare import CloudflareDNSDriver
from app.drivers.dns.digitalocean import DigitalOceanDNSDriver
from app.drivers.dns.route53 import Route53DNSDriver
from app.drivers.dns.technitium_api import TechnitiumAPIDriver
from app.drivers.dns.windows import WindowsDNSDriver
from app.models.dns import (
    DNSPool,
    DNSPoolMember,
    DNSRecord,
    DNSRecordOp,
    DNSServer,
    DNSServerGroup,
    DNSZone,
)
from app.services.dns.pool_apply import apply_pool_state
from app.services.dns.record_ops import (
    apply_pending_agentless_ops,
    enqueue_record_op,
    record_op_payload,
)

ZONE = "example.test."
_NUMBERS = ("priority", "weight", "port")


# ── In-memory providers ─────────────────────────────────────────────────


class Zone:
    """The provider's records: ``(name, type, value)`` rows."""

    def __init__(self) -> None:
        self.exists = True
        self.rows: list[dict[str, Any]] = []
        self.ids = itertools.count(1)
        self.down = False
        self.writes = 0
        self.after_write: Any = None

    def check(self) -> None:
        if self.down:
            raise RuntimeError("provider unreachable")
        if not self.exists:
            raise RuntimeError("no such zone")

    def add(self, name: str, rtype: str, value: str, ttl: Any = 300) -> None:
        self.rows.append(
            {"id": next(self.ids), "name": name, "type": rtype, "value": value, "ttl": ttl}
        )

    def at(self, name: str, rtype: str = "A") -> list[str]:
        return sorted(r["value"] for r in self.rows if r["name"] == name and r["type"] == rtype)


class _Reply:
    def __init__(self, payload: Any, status_code: int = 200) -> None:
        self.status_code = status_code
        self._payload = payload

    def json(self) -> Any:
        return self._payload


class _Client:
    def __init__(self, zone: Zone) -> None:
        self.zone = zone

    async def __aenter__(self) -> Any:
        return self

    async def __aexit__(self, *exc: Any) -> bool:
        return False


class _DigitalOcean(_Client):
    async def get(self, path: str, params: Any = None) -> _Reply:
        self.zone.check()
        records = [
            {
                "id": r["id"],
                "name": r["name"],
                "type": r["type"],
                "data": r["value"],
                "ttl": r["ttl"],
                **{f: r.get(f) for f in _NUMBERS},
            }
            for r in self.zone.rows
        ]
        return _Reply({"domain_records": records, "links": {"pages": {}}})

    async def post(self, path: str, json: Any = None) -> _Reply:
        self.zone.check()
        self.zone.writes += 1
        self.zone.add(json["name"], json["type"], json["data"], json.get("ttl"))
        self.zone.rows[-1].update({f: json.get(f) for f in _NUMBERS})
        return _Reply({"domain_record": {"id": 0}}, 201)

    async def put(self, path: str, json: Any = None) -> _Reply:
        self.zone.check()
        self.zone.writes += 1
        rid = int(path.rsplit("/", 1)[1])
        row = next(r for r in self.zone.rows if r["id"] == rid)
        row.update(value=json["data"], ttl=json.get("ttl"))
        row.update({f: json.get(f) for f in _NUMBERS})
        return _Reply({})

    async def delete(self, path: str, params: Any = None) -> _Reply:
        self.zone.check()
        self.zone.writes += 1
        rid = int(path.rsplit("/", 1)[1])
        self.zone.rows = [r for r in self.zone.rows if r["id"] != rid]
        return _Reply({}, 204)


class _Cloudflare(_Client):
    @staticmethod
    def _ok(result: Any) -> _Reply:
        return _Reply({"success": True, "result": result, "result_info": {"total_pages": 1}})

    def _short(self, fqdn: str) -> str:
        bare = fqdn.rstrip(".")
        return "@" if bare == ZONE.rstrip(".") else bare.removesuffix("." + ZONE.rstrip("."))

    def _wire(self, row: dict[str, Any]) -> dict[str, Any]:
        return {
            "id": str(row["id"]),
            "name": f"{row['name']}.{ZONE.rstrip('.')}",
            "type": row["type"],
            "content": row["value"],
            "ttl": row["ttl"],
        }

    async def get(self, path: str, params: Any = None) -> _Reply:
        self.zone.check()
        if path == "/zones":
            return self._ok([{"id": "z1", "name": ZONE.rstrip(".")}])
        return self._ok(
            [
                self._wire(r)
                for r in self.zone.rows
                if r["name"] == self._short(params["name"])
                and r["type"] == params["type"]
                and params.get("content") in (None, r["value"])
            ]
        )

    async def post(self, path: str, json: Any = None) -> _Reply:
        self.zone.check()
        name = self._short(json["name"])
        if json["content"] in self.zone.at(name, json["type"]):
            return _Reply(
                {"success": False, "errors": [{"message": "An identical record already exists."}]},
                400,
            )
        self.zone.writes += 1
        self.zone.add(name, json["type"], json["content"], json["ttl"])
        return self._ok({})

    async def put(self, path: str, json: Any = None) -> _Reply:
        self.zone.check()
        self.zone.writes += 1
        rid = int(path.rsplit("/", 1)[1])
        row = next(r for r in self.zone.rows if r["id"] == rid)
        row.update(value=json["content"], ttl=json["ttl"])
        return self._ok({})

    async def delete(self, path: str, params: Any = None) -> _Reply:
        self.zone.check()
        self.zone.writes += 1
        rid = int(path.rsplit("/", 1)[1])
        self.zone.rows = [r for r in self.zone.rows if r["id"] != rid]
        return self._ok({})


class _Route53:
    """The three boto3 calls a record write makes."""

    def __init__(self, zone: Zone) -> None:
        self.zone = zone

    def _short(self, fqdn: str) -> str:
        bare = fqdn.rstrip(".")
        return "@" if bare == ZONE.rstrip(".") else bare.removesuffix("." + ZONE.rstrip("."))

    def list_hosted_zones_by_name(self, **_kw: Any) -> dict[str, Any]:
        self.zone.check()
        return {"HostedZones": [{"Id": "/hostedzone/Z1", "Name": ZONE}], "IsTruncated": False}

    def list_resource_record_sets(self, **kw: Any) -> dict[str, Any]:
        self.zone.check()
        name, rtype = self._short(kw["StartRecordName"]), kw["StartRecordType"]
        values = self.zone.at(name, rtype)
        if not values:
            return {"ResourceRecordSets": []}
        ttl = next(r["ttl"] for r in self.zone.rows if r["name"] == name and r["type"] == rtype)
        return {
            "ResourceRecordSets": [
                {
                    "Name": kw["StartRecordName"],
                    "Type": rtype,
                    "TTL": ttl,
                    "ResourceRecords": [{"Value": v} for v in values],
                }
            ]
        }

    def change_resource_record_sets(self, **kw: Any) -> None:
        self.zone.check()
        self.zone.writes += 1
        for change in kw["ChangeBatch"]["Changes"]:
            rrset = change["ResourceRecordSet"]
            name, rtype = self._short(rrset["Name"]), rrset["Type"]
            self.zone.rows = [r for r in self.zone.rows if (r["name"], r["type"]) != (name, rtype)]
            if change["Action"] != "DELETE":
                for v in rrset["ResourceRecords"]:
                    self.zone.add(name, rtype, v["Value"], rrset["TTL"])


async def _technitium_call(zone: Zone, path: str, params: dict[str, Any]) -> dict[str, Any]:
    """Technitium's record calls: ``add`` appends unless ``overwrite``."""
    zone.check()
    if path == "zones/records/get":
        return {}
    fqdn = params["domain"].rstrip(".")
    name = "@" if fqdn == ZONE.rstrip(".") else fqdn.removesuffix("." + ZONE.rstrip("."))
    rtype, value = params["type"], params["ipAddress"]
    zone.writes += 1
    if path == "zones/records/delete":
        zone.rows = [
            r for r in zone.rows if (r["name"], r["type"], r["value"]) != (name, rtype, value)
        ]
        return {}
    assert path == "zones/records/add", path
    if params["overwrite"] == "true":
        zone.rows = [r for r in zone.rows if (r["name"], r["type"]) != (name, rtype)]
    if value not in zone.at(name, rtype):
        zone.add(name, rtype, value, params["ttl"])
    return {}


def _windows_write(zone: Zone, change: Any) -> None:
    """The semantics of both Windows paths: a set replaces what the name holds;
    without one a delete takes one value, an edit replaces, a create adds."""
    zone.check()
    zone.writes += 1
    rec = change.record
    name, rtype = rec.name, rec.record_type
    others = [r for r in zone.rows if (r["name"], r["type"]) != (name, rtype)]
    if change.rrset is not None:
        zone.rows = others
        for member in change.rrset.members:
            zone.add(name, rtype, member.value, change.rrset.ttl)
    elif change.op == "delete":
        zone.rows = [
            r for r in zone.rows if (r["name"], r["type"], r["value"]) != (name, rtype, rec.value)
        ]
    else:
        if change.op == "update":
            zone.rows = others
        if rec.value not in zone.at(name, rtype):
            zone.add(name, rtype, rec.value, rec.ttl)


DRIVERS = ("digitalocean", "cloudflare", "route53", "technitium_api", "windows_dns")


def _install(monkeypatch: pytest.MonkeyPatch, driver: str, zone: Zone) -> None:
    if driver == "digitalocean":
        monkeypatch.setattr(DigitalOceanDNSDriver, "_client", lambda _s, _t: _DigitalOcean(zone))
    elif driver == "cloudflare":
        monkeypatch.setattr(CloudflareDNSDriver, "_client", lambda _s, _t: _Cloudflare(zone))
    elif driver == "technitium_api":

        async def call(
            _s: Any, _c: Any, path: str, _what: str, params: dict[str, Any] | None = None
        ) -> Any:
            return await _technitium_call(zone, path, params or {})

        monkeypatch.setattr(TechnitiumAPIDriver, "_client", lambda _s, *_a: _Client(zone))
        monkeypatch.setattr(TechnitiumAPIDriver, "_call", call)
    elif driver == "windows_dns":

        async def one(_s: Any, _server: Any, change: Any) -> None:
            _windows_write(zone, change)

        async def many(_s: Any, _server: Any, changes: list[Any]) -> list[Any]:
            zone.check()
            for change in changes:
                _windows_write(zone, change)
            return [RecordChangeResult(ok=True, change=c) for c in changes]

        monkeypatch.setattr(WindowsDNSDriver, "apply_record_change", one)
        monkeypatch.setattr(WindowsDNSDriver, "apply_record_changes", many)
    else:
        monkeypatch.setattr(Route53DNSDriver, "_client", lambda _s, _c: _Route53(zone))


# ── SpatiumDDI's side, as the routes do it ──────────────────────────────


class Site:
    def __init__(self, db: AsyncSession, server: DNSServer, zone: DNSZone) -> None:
        self.db, self.server, self.zone = db, server, zone

    async def add(self, name: str, value: str, ttl: int | None = 300) -> DNSRecord:
        record = DNSRecord(
            zone_id=self.zone.id,
            name=name,
            fqdn=f"{name}.{self.zone.name}",
            record_type="A",
            value=value,
            ttl=ttl,
        )
        self.db.add(record)
        await self.db.flush()
        await enqueue_record_op(self.db, self.zone, "create", record_op_payload(record))
        await self.db.commit()
        return record

    async def edit(self, record: DNSRecord, value: str) -> None:
        record.value = value
        await self.db.flush()
        await enqueue_record_op(self.db, self.zone, "update", record_op_payload(record))
        await self.db.commit()

    async def delete(self, record: DNSRecord) -> None:
        await enqueue_record_op(self.db, self.zone, "delete", record_op_payload(record))
        await self.db.delete(record)
        await self.db.commit()

    async def listed(self, name: str) -> list[str]:
        rows = await self.db.execute(
            select(DNSRecord.value).where(DNSRecord.zone_id == self.zone.id, DNSRecord.name == name)
        )
        return sorted(rows.scalars().all())

    async def ops(self) -> list[DNSRecordOp]:
        rows = await self.db.execute(
            select(DNSRecordOp)
            .where(DNSRecordOp.server_id == self.server.id)
            .order_by(DNSRecordOp.created_at, DNSRecordOp.seq)
            .execution_options(populate_existing=True)
        )
        return list(rows.scalars().all())

    async def sweep(self, *, passes: int = 3) -> None:
        """The retries of an hour."""
        for _ in range(passes):
            await apply_pending_agentless_ops(self.db, now=datetime.now(UTC) + timedelta(hours=1))
            await self.db.commit()


async def _site(db: AsyncSession, driver: str) -> Site:
    group = DNSServerGroup(name=f"g-{uuid.uuid4().hex[:6]}")
    db.add(group)
    await db.flush()
    server = DNSServer(
        group_id=group.id,
        driver=driver,
        host="provider.invalid",
        name=f"srv-{uuid.uuid4().hex[:6]}",
        is_primary=True,
        is_enabled=True,
        credentials_encrypted=encrypt_dict(
            {
                "api_token": "t",
                "api_url": "http://provider.invalid:5380",
                "access_key_id": "a",
                "secret_access_key": "s",
            }
        ),
    )
    zone = DNSZone(
        group_id=group.id,
        name=ZONE,
        zone_type="primary",
        kind="forward",
        primary_ns="ns1.example.test.",
        admin_email="admin.example.test.",
    )
    db.add_all([server, zone])
    await db.commit()
    return Site(db, server, zone)


@pytest.fixture(params=DRIVERS)
async def rig(
    request: pytest.FixtureRequest, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> tuple[Site, Zone]:
    provider = Zone()
    _install(monkeypatch, request.param, provider)
    return await _site(db_session, request.param), provider


async def _settled(site: Site) -> None:
    states = {op.state for op in await site.ops()}
    assert states <= {"applied", "superseded"}, states


# ── The issue's table ───────────────────────────────────────────────────


async def test_edit_that_waited_does_not_undo_a_newer_edit(rig: tuple[Site, Zone]) -> None:
    site, provider = rig
    www = await site.add("www", "192.0.2.10")
    provider.down = True
    await site.edit(www, "192.0.2.20")
    provider.down = False
    await site.edit(www, "192.0.2.30")
    assert provider.at("www") == ["192.0.2.30"]
    await site.sweep()

    assert provider.at("www") == await site.listed("www") == ["192.0.2.30"]
    await _settled(site)


async def test_delete_that_waited_does_not_remove_a_record_made_again(
    rig: tuple[Site, Zone],
) -> None:
    site, provider = rig
    mail = await site.add("mail", "192.0.2.10")
    provider.down = True
    await site.delete(mail)
    provider.down = False
    await site.add("mail", "192.0.2.10")
    await site.sweep()

    assert provider.at("mail") == await site.listed("mail") == ["192.0.2.10"]
    await _settled(site)


async def test_add_that_waited_does_not_bring_a_deleted_record_back(
    rig: tuple[Site, Zone],
) -> None:
    site, provider = rig
    provider.down = True
    test = await site.add("test", "192.0.2.10")
    provider.down = False
    await site.delete(test)
    await site.sweep()

    assert provider.at("test") == await site.listed("test") == []
    await _settled(site)


async def test_delete_takes_the_value_an_unsent_edit_was_to_replace(
    rig: tuple[Site, Zone],
) -> None:
    """``shop``: the delete names .20, which the provider never got."""
    site, provider = rig
    shop = await site.add("shop", "192.0.2.10")
    provider.down = True
    await site.edit(shop, "192.0.2.20")
    provider.down = False
    await site.delete(shop)
    await site.sweep()

    assert provider.at("shop") == []
    await _settled(site)


async def test_delete_of_an_imported_record_after_an_unsent_edit(rig: tuple[Site, Zone]) -> None:
    """``shop`` with no op for the original value: imported, or pruned."""
    site, provider = rig
    provider.add("shop", "A", "192.0.2.10")
    shop = DNSRecord(
        zone_id=site.zone.id,
        name="shop",
        fqdn=f"shop.{ZONE}",
        record_type="A",
        value="192.0.2.10",
        ttl=300,
    )
    site.db.add(shop)
    await site.db.commit()
    provider.down = True
    await site.edit(shop, "192.0.2.20")
    provider.down = False
    await site.delete(shop)
    await site.sweep()

    assert provider.at("shop") == []
    await _settled(site)


async def test_a_value_added_by_hand_is_left_when_a_delete_is_delayed(
    rig: tuple[Site, Zone],
) -> None:
    site, provider = rig
    if site.server.driver == "windows_dns":
        # A delete sent as queued carries the (empty) record set, which Windows
        # applies to the whole name, delayed or not (#783).
        pytest.skip("Windows DNS writes a name's whole record set")
    www = await site.add("www", "192.0.2.10")
    provider.add("www", "A", "192.0.2.99")
    provider.down = True
    await site.delete(www)
    provider.down = False
    await site.sweep()

    assert provider.at("www") == ["192.0.2.99"]


async def test_three_edits_with_the_middle_one_landing_last(rig: tuple[Site, Zone]) -> None:
    site, provider = rig
    www = await site.add("www", "192.0.2.10")
    provider.down = True
    await site.edit(www, "192.0.2.20")
    await site.edit(www, "192.0.2.30")
    provider.down = False
    # The older waiting one falls due alone, then the newer.
    ops = await site.ops()
    ops[2].next_attempt_at = datetime.now(UTC) + timedelta(hours=2)
    await site.db.commit()
    await apply_pending_agentless_ops(site.db, now=datetime.now(UTC) + timedelta(hours=1))
    await site.db.commit()
    assert provider.at("www") == ["192.0.2.30"]
    await apply_pending_agentless_ops(site.db, now=datetime.now(UTC) + timedelta(hours=3))
    await site.db.commit()

    assert provider.at("www") == await site.listed("www") == ["192.0.2.30"]
    await _settled(site)


async def test_change_made_while_an_older_one_is_on_the_wire(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A newer change commits and lands while the sweep's call is under way:
    what the sweep sent is older, so the name is sent again."""
    provider = Zone()
    _install(monkeypatch, "cloudflare", provider)
    site = await _site(db_session, "cloudflare")
    www = await site.add("www", "192.0.2.10")
    provider.down = True
    await site.edit(www, "192.0.2.20")
    provider.down = False

    original = CloudflareDNSDriver.apply_record_change
    raced = False

    async def racing(self: Any, server: Any, change: Any) -> None:
        nonlocal raced
        if not raced:
            raced = True
            async with AsyncSession(site.db.bind, expire_on_commit=False) as other:
                record = await other.get(DNSRecord, www.id)
                assert record is not None
                zone = await other.get(DNSZone, site.zone.id)
                assert zone is not None
                record.value = "192.0.2.30"
                await other.flush()
                await enqueue_record_op(other, zone, "update", record_op_payload(record))
                await other.commit()
            assert provider.at("www") == ["192.0.2.30"]
        await original(self, server, change)

    monkeypatch.setattr(CloudflareDNSDriver, "apply_record_change", racing)
    await site.sweep(passes=1)
    await site.sweep()

    assert provider.at("www") == ["192.0.2.30"]
    await _settled(site)


async def test_two_sweep_workers_send_each_name_once(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    provider = Zone()
    _install(monkeypatch, "route53", provider)
    site = await _site(db_session, "route53")
    records = [await site.add(f"h{i}", "192.0.2.10") for i in range(6)]
    provider.down = True
    for r in records:
        await site.edit(r, "192.0.2.20")
    provider.down = False
    provider.writes = 0
    # Due now: with a later ``now`` one worker takes the claim the other has
    # just made for an expired one.
    await site.db.execute(
        update(DNSRecordOp).where(DNSRecordOp.state == "pending").values(next_attempt_at=None)
    )
    await site.db.commit()

    async def worker() -> None:
        async with AsyncSession(site.db.bind, expire_on_commit=False) as s:
            await apply_pending_agentless_ops(s)
            await s.commit()

    await asyncio.gather(worker(), worker())

    assert [provider.at(f"h{i}") for i in range(6)] == [["192.0.2.20"]] * 6
    assert provider.writes == 6
    await _settled(site)


async def test_many_changes_of_one_name_are_sent_once(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    provider = Zone()
    _install(monkeypatch, "route53", provider)
    site = await _site(db_session, "route53")
    www = await site.add("www", "192.0.2.10")
    provider.down = True
    for i in range(11, 61):
        await site.edit(www, f"192.0.2.{i}")
    provider.down = False
    provider.writes = 0
    await site.sweep(passes=1)

    assert provider.at("www") == ["192.0.2.60"]
    assert provider.writes == 1
    await _settled(site)


# ── DNS pools ───────────────────────────────────────────────────────────


async def _pool(site: Site, *states: str) -> DNSPool:
    pool = DNSPool(
        group_id=site.zone.group_id,
        zone_id=site.zone.id,
        name="p",
        record_name="lb",
        record_type="A",
        ttl=60,
        enabled=True,
    )
    site.db.add(pool)
    await site.db.flush()
    for i, state in enumerate(states):
        site.db.add(
            DNSPoolMember(pool_id=pool.id, address=f"192.0.2.{i + 1}", last_check_state=state)
        )
    await site.db.commit()
    return pool


async def _check_results(site: Site, pool_id: uuid.UUID, *states: str) -> None:
    pool = (
        await site.db.execute(
            select(DNSPool)
            .where(DNSPool.id == pool_id)
            .options(selectinload(DNSPool.members))
            .execution_options(populate_existing=True)
        )
    ).scalar_one()
    for member, state in zip(sorted(pool.members, key=lambda m: m.address), states, strict=True):
        member.last_check_state = state
    await apply_pool_state(site.db, pool)
    await site.db.commit()


async def test_pool_that_is_healthy_again_keeps_its_addresses(rig: tuple[Site, Zone]) -> None:
    site, provider = rig
    pool = await _pool(site, "healthy", "healthy")
    await _check_results(site, pool.id, "healthy", "healthy")
    provider.down = True
    await _check_results(site, pool.id, "unhealthy", "unhealthy")
    provider.down = False
    await _check_results(site, pool.id, "healthy", "healthy")
    await site.sweep()

    assert provider.at("lb") == await site.listed("lb") == ["192.0.2.1", "192.0.2.2"]
    await _settled(site)


async def test_pool_member_that_died_again_is_not_brought_back(rig: tuple[Site, Zone]) -> None:
    site, provider = rig
    pool = await _pool(site, "healthy", "unhealthy")
    await _check_results(site, pool.id, "healthy", "unhealthy")
    provider.down = True
    await _check_results(site, pool.id, "healthy", "healthy")
    provider.down = False
    await _check_results(site, pool.id, "healthy", "unhealthy")
    await site.sweep()

    assert provider.at("lb") == await site.listed("lb") == ["192.0.2.1"]
    await _settled(site)


# ── A change already waiting when the fix arrives ───────────────────────


async def test_an_old_waiting_op_behind_an_applied_one_is_not_replayed(
    rig: tuple[Site, Zone],
) -> None:
    """Upgrade: the queued rows carry no ``replaces``."""
    site, provider = rig
    shop = await site.add("shop", "192.0.2.10")
    provider.down = True
    await site.edit(shop, "192.0.2.20")
    ops = await site.ops()
    ops[1].record = {k: v for k, v in ops[1].record.items() if k != "replaces"}
    await site.db.commit()
    provider.down = False
    await site.delete(shop)
    await site.sweep()

    assert provider.at("shop") == []
    await _settled(site)


# ── An edit that still waits when its record is deleted ─────────────────


@pytest.mark.parametrize("delete_while_down", [False, True])
async def test_nothing_comes_back_after_a_delete(
    rig: tuple[Site, Zone], delete_while_down: bool
) -> None:
    """The delete lands at once, or waits too and the edit falls due first."""
    site, provider = rig
    www = await site.add("www", "192.0.2.10")
    provider.down = True
    await site.edit(www, "192.0.2.20")
    provider.down = delete_while_down
    await site.delete(www)
    if delete_while_down:
        ops = await site.ops()
        ops[-1].next_attempt_at = datetime.now(UTC) + timedelta(hours=2)
        await site.db.commit()
        provider.down = False
        await apply_pending_agentless_ops(site.db, now=datetime.now(UTC) + timedelta(hours=1))
        await site.db.commit()
        assert provider.at("www") == []
    else:
        assert provider.at("www") == []
    await apply_pending_agentless_ops(site.db, now=datetime.now(UTC) + timedelta(hours=3))
    await site.db.commit()

    assert provider.at("www") == []
    await _settled(site)


async def test_delete_made_while_the_edit_is_on_the_wire(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The other order: the delete commits and lands after the retry has read
    the zone and before its write arrives."""
    provider = Zone()
    _install(monkeypatch, "cloudflare", provider)
    site = await _site(db_session, "cloudflare")
    www = await site.add("www", "192.0.2.10")
    provider.down = True
    await site.edit(www, "192.0.2.20")
    provider.down = False

    original = CloudflareDNSDriver.apply_record_change
    raced = False

    async def racing(self: Any, server: Any, change: Any) -> None:
        nonlocal raced
        if not raced:
            raced = True
            async with AsyncSession(site.db.bind, expire_on_commit=False) as other:
                record = await other.get(DNSRecord, www.id)
                zone = await other.get(DNSZone, site.zone.id)
                assert record is not None and zone is not None
                await enqueue_record_op(other, zone, "delete", record_op_payload(record))
                await other.delete(record)
                await other.commit()
            assert provider.at("www") == []
        await original(self, server, change)

    monkeypatch.setattr(CloudflareDNSDriver, "apply_record_change", racing)
    await site.sweep(passes=1)
    await site.sweep()

    assert provider.at("www") == []
    await _settled(site)


# ── A removal that the server would match against the new value ─────────


async def _typed(site: Site, rtype: str, value: str, **numbers: int) -> DNSRecord:
    record = DNSRecord(
        zone_id=site.zone.id,
        name="x",
        fqdn=f"x.{ZONE}",
        record_type=rtype,
        value=value,
        ttl=300,
        **numbers,
    )
    site.db.add(record)
    await site.db.flush()
    await enqueue_record_op(site.db, site.zone, "create", record_op_payload(record))
    await site.db.commit()
    return record


@pytest.mark.parametrize("driver", ["windows_dns", "digitalocean"])
async def test_an_mx_made_again_with_another_preference_stays(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, driver: str
) -> None:
    """Windows matches an MX removal by its host, whatever the preference."""
    provider = Zone()
    _install(monkeypatch, driver, provider)
    site = await _site(db_session, driver)
    old = await _typed(site, "MX", "mail.example.test.", priority=10)
    provider.down = True
    await site.delete(old)
    await _typed(site, "MX", "mail.example.test.", priority=20)
    provider.down = False
    await site.sweep()

    assert provider.at("x", "MX") == ["mail.example.test."]
    await _settled(site)


@pytest.mark.parametrize("field, value", [("port", 5061), ("weight", 9)])
async def test_an_srv_edit_that_waited_keeps_the_record(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, field: str, value: int
) -> None:
    """DigitalOcean finds the row without its weight and port."""
    provider = Zone()
    _install(monkeypatch, "digitalocean", provider)
    site = await _site(db_session, "digitalocean")
    srv = await _typed(site, "SRV", "h.example.test.", priority=10, weight=5, port=5060)
    provider.down = True
    setattr(srv, field, value)
    await site.db.flush()
    await enqueue_record_op(site.db, site.zone, "update", record_op_payload(srv))
    await site.db.commit()
    provider.down = False
    await site.sweep()

    assert [r[field] for r in provider.rows] == [value]
    await _settled(site)


async def test_a_respelled_txt_value_is_removed_before_it_is_written(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A provider that reads quoted and unquoted text as one record must not
    be told to remove the old spelling after it wrote the new one."""
    provider = Zone()
    _install(monkeypatch, "digitalocean", provider)
    site = await _site(db_session, "digitalocean")
    txt = await _typed(site, "TXT", '"v=spf1 -all"')
    provider.down = True
    await site.edit(txt, "v=spf1 -all")
    provider.down = False
    sent: list[tuple[str, str]] = []
    original = DigitalOceanDNSDriver.apply_record_change

    async def recording(self: Any, server: Any, change: Any) -> None:
        sent.append((change.op, change.record.value))
        await original(self, server, change)

    monkeypatch.setattr(DigitalOceanDNSDriver, "apply_record_change", recording)
    await site.sweep()

    assert sent == [("delete", '"v=spf1 -all"'), ("update", "v=spf1 -all")]
    assert provider.at("x", "TXT") == ["v=spf1 -all"]
