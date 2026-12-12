"""#1774 / #1779 — technitium_api writes the zone's SOA, apex NS and serial.

Fake-client tests over the driver's real request sequence (what is SENT to
Technitium), the route that drives it, and the serial the sync pill judges.
"""

from __future__ import annotations

import uuid
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.drivers.dns._cloud_base import CloudDNSError
from app.drivers.dns.technitium_api import TechnitiumAPIDriver
from app.models.dns import DNSRecord, DNSServerZoneState, DNSZone
from app.services.dns.drift import zone_state_in_sync
from app.services.technitium.apex import zone_apex
from tests.test_dns_driver_technitium_api import _driver, _ok, _Server
from tests.test_technitium_api_scope_1784 import _group, _h, _token, _zone

_SRV = _Server({"api_url": "https://x.test", "api_token": "t"})
_ZONE = "example.com"


def _soa(serial: int, *, mname: str = "dns-host", rname: str = "hostadmin@example.com") -> Any:
    return {
        "name": _ZONE,
        "type": "SOA",
        "ttl": 900,
        "rData": {
            "primaryNameServer": mname,
            "responsiblePerson": rname,
            "serial": serial,
            "refresh": 900,
            "retry": 300,
            "expire": 604800,
            "minimum": 900,
        },
    }


def _ns(target: str, ttl: int = 3600) -> Any:
    return {"name": _ZONE, "type": "NS", "ttl": ttl, "rData": {"nameServer": target}}


def _read(*records: Any) -> Any:
    return _ok({"zone": {"name": _ZONE}, "records": list(records)})


def _apex(**kw: Any) -> dict[str, Any]:
    zone = {
        "primary_ns": "ns1.example.com.",
        "admin_email": "hostmaster.example.com.",
        "ttl": 3600,
        "refresh": 7200,
        "retry": 900,
        "expire": 1209600,
        "minimum": 300,
        "records": [],
    }
    zone.update(kw)
    apex = zone_apex(_ZONE, zone)
    assert apex is not None
    return apex


def _paths(fake: Any) -> list[str]:
    return [c["path"].removeprefix("/api/") for c in fake.calls]


def _sent(fake: Any, path: str) -> list[dict[str, Any]]:
    return [c["params"] for c in fake.calls if c["path"] == f"/api/{path}"]


@pytest.mark.asyncio
async def test_soa_and_apex_ns_are_written_from_the_zone(monkeypatch: pytest.MonkeyPatch) -> None:
    drv, fake = _driver(
        monkeypatch,
        [
            _read(_soa(1), _ns("dns-host")),
            _ok({}),  # SOA update
            _ok({}),  # NS add
            _ok({}),  # NS delete of the daemon's own
            _read(_soa(2)),
        ],
    )
    await drv.apply_zone_apex(_SRV, "example.com.", _apex())
    soa = _sent(fake, "zones/records/update")[0]
    assert soa["type"] == "SOA"
    assert soa["primaryNameServer"] == "ns1.example.com"
    assert soa["responsiblePerson"] == "hostmaster@example.com"
    assert (soa["refresh"], soa["retry"], soa["expire"], soa["minimum"]) == (
        7200,
        900,
        1209600,
        300,
    )
    assert soa["ttl"] == 3600
    assert _sent(fake, "zones/records/add")[0]["nameServer"] == "ns1.example.com"
    assert _sent(fake, "zones/records/delete")[0]["nameServer"] == "dns-host"
    # The new name server is in before the old one goes.
    assert _paths(fake).index("zones/records/add") < _paths(fake).index("zones/records/delete")


@pytest.mark.asyncio
async def test_a_zone_behind_ours_is_raised_to_our_serial(monkeypatch: pytest.MonkeyPatch) -> None:
    """Technitium adopts a SOA serial that is higher than its own."""
    apex = _apex()
    current = _soa(
        1,
        mname="ns1.example.com",
        rname="hostmaster@example.com",
    )
    current["rData"].update(refresh=7200, retry=900, expire=1209600, minimum=300)
    current["ttl"] = 3600
    drv, fake = _driver(
        monkeypatch, [_read(current, _ns("ns1.example.com")), _ok({}), _read(_soa(50))]
    )
    served = await drv.apply_zone_apex(_SRV, "example.com.", apex, serial=50)
    assert [p["serial"] for p in _sent(fake, "zones/records/update")] == [50]
    assert served == 50


@pytest.mark.asyncio
async def test_a_zone_ahead_of_ours_is_not_rewritten(monkeypatch: pytest.MonkeyPatch) -> None:
    """Every SOA write bumps the serial, so a converged apex is left alone."""
    current = _soa(143, mname="ns1.example.com", rname="hostmaster@example.com")
    current["rData"].update(refresh=7200, retry=900, expire=1209600, minimum=300)
    current["ttl"] = 3600
    drv, fake = _driver(monkeypatch, [_read(current, _ns("ns1.example.com"))])
    served = await drv.apply_zone_apex(_SRV, "example.com.", _apex(), serial=50)
    # Nothing written, so the one read is what it serves: no second read.
    assert _paths(fake) == ["zones/records/get"]
    assert served == 143


@pytest.mark.asyncio
async def test_the_returned_serial_is_read_back_not_the_one_asked_for(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    drv, _ = _driver(
        monkeypatch,
        [_read(_soa(1), _ns("dns-host")), _ok({}), _ok({}), _ok({}), _read(_soa(7))],
    )
    assert await drv.apply_zone_apex(_SRV, "example.com.", _apex(), serial=500) == 7


@pytest.mark.asyncio
async def test_an_unreadable_serial_is_none_not_a_guess(monkeypatch: pytest.MonkeyPatch) -> None:
    drv, _ = _driver(
        monkeypatch,
        [
            _read(_soa(1), _ns("dns-host")),
            _ok({}),
            _ok({}),
            _ok({}),
            _FakeError(),
        ],
    )
    assert await drv.apply_zone_apex(_SRV, "example.com.", _apex(), serial=500) is None


class _FakeError:
    """A response that is not a Technitium envelope."""

    status_code = 502

    def json(self) -> Any:
        return {}


@pytest.mark.asyncio
async def test_a_missing_zone_is_refused_before_any_write(monkeypatch: pytest.MonkeyPatch) -> None:
    """``zone=`` resolves to the enclosing zone when the zone is absent."""
    drv, fake = _driver(monkeypatch, [_ok({"zone": {"name": "com"}, "records": []})])
    with pytest.raises(CloudDNSError, match="not found on the server"):
        await drv.apply_zone_apex(_SRV, "example.com.", _apex(), serial=5)
    assert _paths(fake) == ["zones/records/get"]


def test_a_zone_that_sets_nothing_leaves_the_apex_alone() -> None:
    assert zone_apex(_ZONE, {"records": []}) is None


def test_a_zone_without_names_still_carries_its_timers_and_ttl() -> None:
    """An auto-created reverse zone has no Primary NS / Admin Email / NS, but
    its refresh / retry / expire / minimum and TTL still reach the server."""
    apex = zone_apex(
        _ZONE,
        {
            "records": [],
            "ttl": 3600,
            "refresh": 7200,
            "retry": 600,
            "expire": 86400,
            "minimum": 300,
        },
    )
    assert apex == {
        "ns": [],
        "soa": {"refresh": 7200, "retry": 600, "expire": 86400, "minimum": 300},
        "ttl": 3600,
    }


@pytest.mark.asyncio
async def test_a_nameless_zones_timers_are_written_and_the_daemons_names_stand(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    apex = zone_apex(_ZONE, {"records": [], "refresh": 3600, "retry": 600, "minimum": 300})
    assert apex is not None
    drv, fake = _driver(monkeypatch, [_read(_soa(1), _ns("dns-host")), _ok({}), _read(_soa(2))])
    await drv.apply_zone_apex(_SRV, "example.com.", apex)
    soa = _sent(fake, "zones/records/update")[0]
    assert (soa["refresh"], soa["retry"], soa["minimum"]) == (3600, 600, 300)
    assert soa["primaryNameServer"] == "dns-host"
    assert _sent(fake, "zones/records/add") == []
    assert _sent(fake, "zones/records/delete") == []


@pytest.mark.asyncio
async def test_a_nameless_zone_already_served_with_its_timers_is_not_rewritten(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Every zone now has an apex, so one already in line must cost no write:
    each SOA update moves Technitium's serial, and a pass that wrote it anyway
    would bump every reverse zone on every apply."""
    apex = zone_apex(
        _ZONE,
        {"records": [], "ttl": 900, "refresh": 900, "retry": 300, "expire": 604800, "minimum": 900},
    )
    assert apex is not None
    drv, fake = _driver(monkeypatch, [_read(_soa(7), _ns("dns-host"))])
    assert await drv.apply_zone_apex(_SRV, "example.com.", apex, serial=5) == 7
    assert _paths(fake) == ["zones/records/get"]


@pytest.mark.asyncio
async def test_the_ns_changes_come_before_the_soa_write(monkeypatch: pytest.MonkeyPatch) -> None:
    """Each NS write moves Technitium's serial on, so a SOA written first
    would be overtaken and the zone would end above ours (#1774)."""
    drv, fake = _driver(
        monkeypatch,
        [_read(_soa(1), _ns("dns-host")), _ok({}), _ok({}), _ok({}), _read(_soa(50))],
    )
    await drv.apply_zone_apex(_SRV, "example.com.", _apex(), serial=50)
    paths = _paths(fake)
    assert paths.index("zones/records/delete") < paths.index("zones/records/update")
    assert paths.index("zones/records/add") < paths.index("zones/records/update")


# ── the routes ──────────────────────────────────────────────────────────


@pytest.fixture()
def driver_mocks(monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    m = SimpleNamespace(
        zone=AsyncMock(return_value=True),
        apex=AsyncMock(return_value=41),
    )
    monkeypatch.setattr(TechnitiumAPIDriver, "apply_zone_change", m.zone)
    monkeypatch.setattr(TechnitiumAPIDriver, "apply_zone_apex", m.apex)
    return m


@pytest.mark.asyncio
async def test_create_writes_the_apex_and_records_the_served_serial(
    client: AsyncClient, db_session: AsyncSession, driver_mocks: SimpleNamespace
) -> None:
    t = await _token(db_session)
    g = await _group(db_session, "technitium_api")
    await db_session.commit()
    r = await client.post(
        f"/api/v1/dns/groups/{g.id}/zones",
        headers=_h(t),
        json={
            "name": "apex.example.com.",
            "primary_ns": "ns1.apex.example.com.",
            "admin_email": "hostmaster.apex.example.com.",
            "refresh": 7200,
        },
    )
    assert r.status_code == 201, r.text
    assert driver_mocks.apex.await_count == 1
    args = driver_mocks.apex.await_args
    apex = args.args[2]
    assert apex["soa"]["primaryNameServer"] == "ns1.apex.example.com"
    assert apex["soa"]["refresh"] == 7200
    assert apex["ns"] == ["ns1.apex.example.com"]
    # The serial the server answered with is what the sync state holds.
    state = (await db_session.execute(select(DNSServerZoneState))).scalar_one()
    assert state.current_serial == 41


@pytest.mark.asyncio
async def test_a_refused_apex_fails_the_create_and_removes_the_zone(
    client: AsyncClient, db_session: AsyncSession, driver_mocks: SimpleNamespace
) -> None:
    driver_mocks.apex.side_effect = CloudDNSError("Technitium rejected the SOA update")
    t = await _token(db_session)
    g = await _group(db_session, "technitium_api")
    await db_session.commit()
    r = await client.post(
        f"/api/v1/dns/groups/{g.id}/zones",
        headers=_h(t),
        json={"name": "refused.example.com.", "primary_ns": "ns1.example.com."},
    )
    assert r.status_code == 502, r.text
    assert "rejected the SOA update" in r.text
    ops = [c.args[2] for c in driver_mocks.zone.await_args_list]
    assert ops == ["create", "delete"]


@pytest.mark.asyncio
async def test_update_writes_a_changed_soa_and_refuses_when_the_server_does(
    client: AsyncClient, db_session: AsyncSession, driver_mocks: SimpleNamespace
) -> None:
    t = await _token(db_session)
    g = await _group(db_session, "technitium_api")
    z = await _zone(db_session, g)
    db_session.add(
        DNSRecord(
            zone_id=z.id,
            name="@",
            fqdn=z.name.rstrip("."),
            record_type="NS",
            value="ns2.example.com.",
            ttl=600,
        )
    )
    await db_session.commit()
    url = f"/api/v1/dns/groups/{g.id}/zones/{z.id}"
    r = await client.put(
        url, headers=_h(t), json={"admin_email": "ops.example.com.", "refresh": 5000}
    )
    assert r.status_code == 200, r.text
    apex = driver_mocks.apex.await_args.args[2]
    assert apex["soa"]["responsiblePerson"] == "ops@example.com"
    assert apex["soa"]["refresh"] == 5000
    assert apex["ns"] == ["ns2.example.com"]
    # An edit that does not touch the SOA sends nothing.
    driver_mocks.apex.reset_mock()
    assert (await client.put(url, headers=_h(t), json={"color": "red"})).status_code == 200
    assert driver_mocks.apex.await_count == 0
    # A server that refuses the change leaves the row as it was.
    driver_mocks.apex.side_effect = CloudDNSError("boom")
    bad = await client.put(url, headers=_h(t), json={"refresh": 4000})
    assert bad.status_code == 502, bad.text
    assert "not saved" in bad.text


# ── what the sync pill calls converged ──────────────────────────────────


@pytest.mark.parametrize("driver", ["technitium", "technitium_api"])
def test_technitium_is_in_sync_at_or_past_our_serial_never_below(driver: str) -> None:
    zone = DNSZone(id=uuid.uuid4(), name="z.", group_id=uuid.uuid4(), zone_type="primary")
    assert zone_state_in_sync(zone, 143, 50, driver)
    assert zone_state_in_sync(zone, 50, 50, driver)
    assert not zone_state_in_sync(zone, 1, 50, driver)
    # Every other driver still has to serve exactly ours.
    assert not zone_state_in_sync(zone, 143, 50, "bind9")


# ── record writes keep the served serial current (#1779) ────────────────


@pytest.mark.asyncio
async def test_reconcile_zone_serial_raises_a_zone_behind_ours_and_leaves_the_apex(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Ours moved to a new day's YYYYMMDD00 past what the server numbered."""
    drv, fake = _driver(
        monkeypatch,
        [
            _read(_soa(2026120306), _ns("dns-host")),
            _ok({}),
            _read(_soa(2026120400), _ns("dns-host")),
        ],
    )
    assert await drv.reconcile_zone_serial(_SRV, "example.com.", 2026120400) == 2026120400
    soa = _sent(fake, "zones/records/update")
    assert [p["serial"] for p in soa] == [2026120400]
    # The SOA fields stay the server's, and no NS is touched.
    assert soa[0]["primaryNameServer"] == "dns-host"
    assert _sent(fake, "zones/records/add") == []
    assert _sent(fake, "zones/records/delete") == []


class _RecordProvider:
    """A fake technitium_api server whose serial moves on every record write."""

    def __init__(self, serial: int) -> None:
        self.serial = serial
        self.asked: list[tuple[str, int | None]] = []

    async def apply_record_change(self, _server: Any, _change: Any) -> None:
        self.serial += 1

    async def reconcile_zone_serial(self, _server: Any, zone: str, target: int | None) -> int:
        self.asked.append((zone, target))
        if target is not None and target > self.serial:
            self.serial = target
        return self.serial


async def _dispatch_one(
    db: AsyncSession, monkeypatch: pytest.MonkeyPatch, provider: Any, target: int
) -> tuple[Any, Any]:
    from datetime import UTC, datetime

    from app.models.dns import DNSRecordOp, DNSServer
    from app.services.dns import record_ops
    from tests.conftest import _test_engine

    monkeypatch.setattr(record_ops, "get_driver", lambda _name: provider)
    g = await _group(db, "technitium_api")
    server = (await db.execute(select(DNSServer).where(DNSServer.group_id == g.id))).scalar_one()
    z = await _zone(db, g)
    op = DNSRecordOp(
        server_id=server.id,
        zone_id=z.id,
        zone_name=z.name,
        op="create",
        record={"name": "www", "type": "A", "value": "192.0.2.10"},
        target_serial=target,
        state="pending",
    )
    db.add(op)
    await db.commit()
    claimed_at = datetime.now(UTC)
    rows = await record_ops._claim(db, [op.id], now=claimed_at)
    await db.commit()
    await record_ops._dispatch_claimed(
        _test_engine, server, rows, batched=False, claimed_at=claimed_at
    )
    return server, z


@pytest.mark.asyncio
async def test_a_record_write_stores_the_serial_the_server_then_serves(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The serial read at create went stale on the first record write, and a
    zone written on a later day stayed below ours: drift that was not there."""
    provider = _RecordProvider(serial=2026120306)
    server, z = await _dispatch_one(db_session, monkeypatch, provider, 2026120400)
    server_id, zone_id, zone_name = server.id, z.id, z.name
    assert provider.asked == [(zone_name, 2026120400)]
    db_session.expire_all()
    state = (
        await db_session.execute(
            select(DNSServerZoneState).where(
                DNSServerZoneState.server_id == server_id,
                DNSServerZoneState.zone_id == zone_id,
            )
        )
    ).scalar_one()
    assert state.current_serial == 2026120400
    zone = DNSZone(id=zone_id, name=zone_name, group_id=uuid.uuid4(), zone_type="primary")
    assert zone_state_in_sync(zone, state.current_serial, 2026120400, "technitium_api")


@pytest.mark.asyncio
async def test_a_driver_without_the_hook_stores_nothing(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    class _Plain:
        async def apply_record_change(self, _server: Any, _change: Any) -> None:
            return None

    await _dispatch_one(db_session, monkeypatch, _Plain(), 2026120400)
    assert (await db_session.execute(select(DNSServerZoneState))).first() is None


class _ProvisionProvider:
    def __init__(self, apex_error: Exception | None = None) -> None:
        self.apex_error = apex_error
        self.apexes: list[tuple[str, Any, int | None]] = []

    async def apply_zone_change(self, _server: Any, _zone: Any, _op: str) -> bool:
        return True

    async def apply_zone_apex(
        self, _server: Any, zone_name: str, apex: Any, serial: int | None = None
    ) -> int:
        self.apexes.append((zone_name, apex, serial))
        if self.apex_error is not None:
            raise self.apex_error
        return serial or 1


async def _due_zone(db: AsyncSession) -> DNSZone:
    from datetime import UTC, datetime

    g = await _group(db, "technitium_api")
    z = await _zone(db, g)
    z.agentless_create_due_at = datetime.now(UTC)
    await db.commit()
    return z


@pytest.mark.asyncio
async def test_a_zone_provisioned_after_commit_gets_its_apex(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An imported zone, or a subnet's auto-created reverse zone, is created
    by the post-commit provisioner, not the zone route: it took Technitium's
    own SOA and NS until #1774 covered this path too."""
    from app.services.dns import record_ops
    from tests.conftest import _test_engine

    provider = _ProvisionProvider()
    monkeypatch.setattr(record_ops, "get_driver", lambda _name: provider)
    z = await _due_zone(db_session)
    outcomes = await record_ops._ensure_zone_at_provider(_test_engine, z.id)
    assert list(outcomes.values()) == [None]
    [(name, apex, serial)] = provider.apexes
    assert name == z.name
    assert apex["soa"]["primaryNameServer"] == "ns1.example.com"
    assert apex["soa"]["responsiblePerson"] == "admin@example.com"
    assert serial == z.last_serial
    zone_id = z.id
    db_session.expire_all()
    row = await db_session.get(DNSZone, zone_id)
    assert row is not None and row.agentless_create_due_at is None


@pytest.mark.asyncio
async def test_a_refused_apex_keeps_the_provisioning_due(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.services.dns import record_ops
    from tests.conftest import _test_engine

    provider = _ProvisionProvider(apex_error=CloudDNSError("SOA refused"))
    monkeypatch.setattr(record_ops, "get_driver", lambda _name: provider)
    z = await _due_zone(db_session)
    outcomes = await record_ops._ensure_zone_at_provider(_test_engine, z.id)
    assert list(outcomes.values()) == ["SOA refused"]
    zone_id = z.id
    db_session.expire_all()
    row = await db_session.get(DNSZone, zone_id)
    assert row is not None and row.agentless_create_due_at is not None
