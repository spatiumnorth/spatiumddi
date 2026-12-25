"""#6196 — Windows DHCP reports host names fully qualified.

``winlab-client.lab.example.test`` was folded into the one label
``winlab-client-lab-example-test`` in IPAM and DNS, and a reservation Windows
had renamed that way published ``…lab.example.test.lab.example.test``. The
first poll with the fix also has to repair what earlier polls stored.
"""

from __future__ import annotations

import json
import uuid
from types import SimpleNamespace
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.dns_names import host_of_fqdn, reported_reservation_name
from app.drivers.dhcp import windows
from app.models.dhcp import DHCPServer, DHCPServerGroup, DHCPStaticAssignment
from app.models.dns import DNSRecord, DNSServerGroup, DNSZone
from app.models.ipam import IPAddress, IPBlock, IPSpace, Subnet
from app.services.cutover import parity
from app.services.cutover.canonical import ParityReport
from app.services.dhcp import pull_leases
from app.services.dhcp_import.windows_dhcp_pull import parse_windows_dhcp_server

DOMAIN = "lab.example.test"
MAC = "aa-bb-cc-00-72-52"
LEASE_IP = "10.72.0.11"
RES_IP = "10.72.0.52"


class _Windows:
    def __init__(self) -> None:
        self.lease_name: str | None = None
        self.reservation_name: str | None = None

    def run(self, _server: Any, _creds: Any, script: str, **_kw: Any) -> str:
        if "Get-DhcpServerv4Lease" in script:
            if self.lease_name is None:
                return ""
            return json.dumps(
                {
                    "ScopeId": "10.72.0.0",
                    "IPAddress": LEASE_IP,
                    "ClientId": "aa-bb-cc-00-72-11",
                    "HostName": self.lease_name,
                    "AddressState": "Active",
                    "LeaseExpiryTime": "2030-01-01T00:00:00.0000000-05:00",
                }
            )
        if "Get-DhcpServerv4Failover" in script:
            return json.dumps({"ok": True, "relationships": []})
        reservations = []
        if self.reservation_name is not None:
            reservations = [{"ip_address": RES_IP, "client_id": MAC, "name": self.reservation_name}]
        return json.dumps(
            [
                {
                    "scope_id": "10.72.0.0",
                    "subnet_mask": "255.255.255.0",
                    "name": "s",
                    "state": "Active",
                    "lease_duration_seconds": 3600,
                    "start_range": "10.72.0.10",
                    "end_range": "10.72.0.200",
                    "options": {"15": {"name": "DNS Domain Name", "value": [DOMAIN]}},
                    "reservations": reservations,
                }
            ]
        )


@pytest.fixture
def win(monkeypatch: pytest.MonkeyPatch) -> _Windows:
    fake = _Windows()
    monkeypatch.setattr(windows, "_run_ps", fake.run)
    monkeypatch.setattr(windows, "_load_credentials", lambda _server: {})
    return fake


async def _world(db: AsyncSession) -> DHCPServer:
    dns_group = DNSServerGroup(name=f"d-{uuid.uuid4().hex[:6]}")
    space = IPSpace(name=f"sp-{uuid.uuid4().hex[:6]}", description="")
    group = DHCPServerGroup(name=f"g-{uuid.uuid4().hex[:6]}", description="")
    db.add_all([dns_group, space, group])
    await db.flush()
    zone = DNSZone(
        group_id=dns_group.id,
        name=f"{DOMAIN}.",
        zone_type="primary",
        kind="forward",
        primary_ns=f"ns1.{DOMAIN}.",
        admin_email=f"admin.{DOMAIN}.",
    )
    block = IPBlock(space_id=space.id, network="10.72.0.0/16", name="b")
    db.add_all([zone, block])
    await db.flush()
    subnet = Subnet(
        space_id=space.id,
        block_id=block.id,
        network="10.72.0.0/24",
        name="n",
        dns_inherit_settings=False,
        dns_group_ids=[str(dns_group.id)],
        dns_zone_id=str(zone.id),
        ddns_inherit_settings=False,
        ddns_enabled=True,
        ddns_hostname_policy="client_or_generated",
    )
    server = DHCPServer(
        name=f"w-{uuid.uuid4().hex[:6]}",
        driver="windows_dhcp",
        host="dhcp.example.test",
        port=67,
        server_group_id=group.id,
    )
    db.add_all([subnet, server])
    await db.commit()
    return server


async def _sync(db: AsyncSession, server: DHCPServer) -> None:
    await db.refresh(server)
    result = await pull_leases.pull_leases_from_server(db, server, apply=True)
    await db.commit()
    assert result.errors == []


async def _hostname(db: AsyncSession, ip: str) -> str | None:
    db.expire_all()
    rows = (await db.execute(select(IPAddress))).scalars().all()
    return next(r.hostname for r in rows if str(r.address) == ip)


async def _a_records(db: AsyncSession) -> list[tuple[str, str]]:
    rows = (await db.execute(select(DNSRecord).where(DNSRecord.record_type == "A"))).scalars().all()
    return sorted((r.name, r.value) for r in rows)


@pytest.mark.asyncio
async def test_a_lease_is_named_by_its_host_label(db_session: AsyncSession, win: _Windows) -> None:
    server = await _world(db_session)
    win.lease_name = f"winlab-client.{DOMAIN}"

    await _sync(db_session, server)

    assert await _hostname(db_session, LEASE_IP) == "winlab-client"
    assert await _a_records(db_session) == [("winlab-client", LEASE_IP)]


def _as_before_the_fix(patch: pytest.MonkeyPatch) -> None:
    """Both names taken whole, as every poll did."""
    patch.setattr(windows, "host_of_fqdn", lambda raw: raw)
    patch.setattr(pull_leases, "reported_reservation_name", lambda reported, _s, _d: reported or "")


@pytest.mark.asyncio
async def test_a_lease_name_stored_in_full_is_repaired(
    db_session: AsyncSession, win: _Windows, monkeypatch: pytest.MonkeyPatch
) -> None:
    server = await _world(db_session)
    win.lease_name = f"winlab-client.{DOMAIN}"
    with monkeypatch.context() as before:
        _as_before_the_fix(before)
        await _sync(db_session, server)
    assert await _a_records(db_session) == [("winlab-client-lab-example-test", LEASE_IP)]

    await _sync(db_session, server)

    assert await _hostname(db_session, LEASE_IP) == "winlab-client"
    assert await _a_records(db_session) == [("winlab-client", LEASE_IP)]


@pytest.mark.asyncio
async def test_a_reservation_name_stored_in_full_is_repaired(
    db_session: AsyncSession, win: _Windows, monkeypatch: pytest.MonkeyPatch
) -> None:
    server = await _world(db_session)
    win.reservation_name = f"printer.{DOMAIN}"
    with monkeypatch.context() as before:
        _as_before_the_fix(before)
        await _sync(db_session, server)
    # Published with the domain twice.
    assert await _a_records(db_session) == [(f"printer.{DOMAIN}", RES_IP)]

    await _sync(db_session, server)

    assert await _hostname(db_session, RES_IP) == "printer"
    assert await _a_records(db_session) == [("printer", RES_IP)]


@pytest.mark.asyncio
async def test_windows_renaming_a_reservation_keeps_the_typed_name(
    db_session: AsyncSession, win: _Windows
) -> None:
    server = await _world(db_session)
    win.reservation_name = "WinLab-Client"
    await _sync(db_session, server)

    # The client takes the reservation; Windows renames it, here into a domain
    # this network knows nothing about.
    win.reservation_name = "winlab-client.corp.example.net"
    await _sync(db_session, server)

    db_session.expire_all()
    static = (await db_session.execute(select(DHCPStaticAssignment))).scalar_one()
    assert static.hostname == "WinLab-Client"
    assert await _a_records(db_session) == [("winlab-client", RES_IP)]


@pytest.mark.asyncio
async def test_import_and_parity_drop_the_scope_domain(
    db_session: AsyncSession, win: _Windows
) -> None:
    win.reservation_name = f"printer.{DOMAIN}"
    server = SimpleNamespace(id="s", name="dhcp1", host="h", driver="windows_dhcp")

    preview = await parse_windows_dhcp_server(server)

    assert [r.hostname for r in preview.scopes[0].reservations] == ["printer"]
    report = ParityReport(kind="dhcp_scope", source_ref="10.72.0.0")
    source = (await windows.WindowsDHCPReadOnlyDriver().get_scopes(server))[0]
    ours = DHCPStaticAssignment(
        ip_address=RES_IP, mac_address=MAC.replace("-", ":"), hostname="printer"
    )
    parity._diff_dhcp_reservations(
        report, source=source, statics=[ours], windows_only_class="missing_on_target"
    )
    assert (report.in_sync, report.differences) == (1, [])


@pytest.mark.parametrize(
    ("reported", "expected"),
    [
        ("pc.lab.example.test", "pc"),
        ("pc.other.example.net.", "pc"),
        ("four.sub.lab.example.test", "four"),
        ("plain", "plain"),
        ("10.0.0.5", "10.0.0.5"),
        ("", None),
    ],
)
def test_host_of_fqdn(reported: str, expected: str | None) -> None:
    assert host_of_fqdn(reported) == expected


@pytest.mark.parametrize(
    ("reported", "stored", "expected"),
    [
        ("pc.lab.example.test", None, "pc"),
        ("PC.Lab.Example.Test.", None, "PC"),
        ("four.sub.lab.example.test", None, "four.sub"),
        ("pc.lab.example.test", "pc.lab.example.test", "pc"),
        ("pc.corp.example.net", "pc", "pc"),
        # Another domain, nothing held: taken as reported.
        ("pc.corp.example.net", None, "pc.corp.example.net"),
        # One more label that is no known domain is a rename, not an expansion.
        ("web.prod", "web", "web.prod"),
        ("printer2", "printer", "printer2"),
    ],
)
def test_reported_reservation_name(reported: str, stored: str | None, expected: str) -> None:
    assert reported_reservation_name(reported, stored, [DOMAIN]) == expected
