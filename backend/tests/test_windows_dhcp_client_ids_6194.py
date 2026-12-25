"""#6194 — Windows DHCP leases whose client id is not a MAC.

systemd-networkd identifies itself with an RFC 4361 id (``ff`` + IAID + DUID),
which Windows shows as dash-separated hex. The driver dropped every such lease,
so the sync imported nothing for it, said nothing, and IPAM showed the address
as free. These tests feed the real driver the strings Windows Server 2025 shows.
"""

from __future__ import annotations

import json
import uuid
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.drivers.dhcp import windows
from app.models.dhcp import DHCPLease, DHCPLeaseHistory, DHCPServer, DHCPServerGroup
from app.models.ipam import IPAddress, IPBlock, IPSpace, Subnet
from app.services.dhcp.pull_leases import PullLeasesResult, pull_leases_from_server

# Exactly as Get-DhcpServerv4Lease printed them.
RFC4361 = "ff-12-34-56-78-00-02-00-00-ab-11-01-02-03-04-05-06-07-13"
DUID_ONLY = "00-02-00-00-ab-11-aa-bb-cc-dd-ee-ff-70-14"
SHORT = "aa-bb-cc-dd"


class _Windows:
    """What the server answers, per cmdlet script."""

    def __init__(self) -> None:
        self.leases: dict[str, str] = {}  # ip -> ClientId
        self.reservations: list[dict[str, str]] = []

    def run(self, _server: Any, _creds: Any, script: str, **_kw: Any) -> str:
        if "Get-DhcpServerv4Lease" in script:
            return json.dumps(
                [
                    {
                        "ScopeId": "10.71.0.0",
                        "IPAddress": ip,
                        "ClientId": client_id,
                        "HostName": "h" + ip.rsplit(".", 1)[1],
                        "AddressState": "Active",
                        "LeaseExpiryTime": "2030-01-01T00:00:00.0000000-05:00",
                    }
                    for ip, client_id in self.leases.items()
                ]
            )
        if "Get-DhcpServerv4Failover" in script:
            return json.dumps({"ok": True, "relationships": []})
        return json.dumps(
            [
                {
                    "scope_id": "10.71.0.0",
                    "subnet_mask": "255.255.255.0",
                    "name": "s",
                    "state": "Active",
                    "lease_duration_seconds": 3600,
                    "start_range": "10.71.0.10",
                    "end_range": "10.71.0.200",
                    "reservations": self.reservations,
                }
            ]
        )


@pytest.fixture
def win(monkeypatch: pytest.MonkeyPatch) -> _Windows:
    fake = _Windows()
    monkeypatch.setattr(windows, "_run_ps", fake.run)
    monkeypatch.setattr(windows, "_load_credentials", lambda _server: {})
    return fake


async def _world(db: AsyncSession) -> tuple[DHCPServer, Subnet]:
    space = IPSpace(name=f"sp-{uuid.uuid4().hex[:6]}", description="")
    group = DHCPServerGroup(name=f"g-{uuid.uuid4().hex[:6]}", description="")
    db.add_all([space, group])
    await db.flush()
    block = IPBlock(space_id=space.id, network="10.71.0.0/16", name="b")
    db.add(block)
    await db.flush()
    subnet = Subnet(space_id=space.id, block_id=block.id, network="10.71.0.0/24", name="n")
    server = DHCPServer(
        name=f"w-{uuid.uuid4().hex[:6]}",
        driver="windows_dhcp",
        host="dhcp.example.test",
        port=67,
        server_group_id=group.id,
    )
    db.add_all([subnet, server])
    await db.commit()
    return server, subnet


async def _sync(db: AsyncSession, server: DHCPServer) -> PullLeasesResult:
    result = await pull_leases_from_server(db, server, apply=True)
    await db.commit()
    assert result.errors == []
    return result


async def _leases(db: AsyncSession) -> dict[str, DHCPLease]:
    db.expire_all()
    rows = (await db.execute(select(DHCPLease))).scalars().all()
    return {str(r.ip_address): r for r in rows}


async def _addresses(db: AsyncSession) -> dict[str, IPAddress]:
    rows = (await db.execute(select(IPAddress))).scalars().all()
    return {str(r.address): r for r in rows}


@pytest.mark.asyncio
async def test_leases_without_a_mac_reach_ipam(db_session: AsyncSession, win: _Windows) -> None:
    server, _ = await _world(db_session)
    await db_session.refresh(server)
    win.leases = {"10.71.0.13": RFC4361, "10.71.0.14": DUID_ONLY, "10.71.0.15": SHORT}

    first = await _sync(db_session, server)
    assert (first.imported, first.ipam_created, first.warnings) == (3, 3, [])

    leases = await _leases(db_session)
    rfc = leases["10.71.0.13"]
    assert rfc.mac_address is None
    assert rfc.iaid == 0x12345678
    assert rfc.duid == "00:02:00:00:ab:11:01:02:03:04:05:06:07:13"
    assert rfc.client_id == RFC4361
    assert leases["10.71.0.14"].duid == DUID_ONLY.replace("-", ":")
    assert leases["10.71.0.15"].duid == "aa:bb:cc:dd"
    assert leases["10.71.0.15"].iaid is None
    rows = await _addresses(db_session)
    for ip, name in (("10.71.0.13", "h13"), ("10.71.0.14", "h14"), ("10.71.0.15", "h15")):
        assert (rows[ip].status, rows[ip].mac_address, rows[ip].hostname) == ("dhcp", None, name)

    # A second poll of the same wire updates the same rows.
    await db_session.refresh(server)
    second = await _sync(db_session, server)
    assert (second.imported, second.refreshed, second.removed) == (0, 3, 0)
    assert len(await _leases(db_session)) == 3


@pytest.mark.asyncio
async def test_a_change_of_identifier_keeps_one_lease_and_records_the_old(
    db_session: AsyncSession, win: _Windows
) -> None:
    server, _ = await _world(db_session)
    await db_session.refresh(server)
    win.leases = {"10.71.0.13": RFC4361}
    await _sync(db_session, server)

    # The operator sets the client to send its MAC instead.
    win.leases = {"10.71.0.13": "aa-bb-cc-00-71-13"}
    await db_session.refresh(server)
    await _sync(db_session, server)
    lease = (await _leases(db_session))["10.71.0.13"]
    assert (str(lease.mac_address), lease.duid, lease.iaid) == ("aa:bb:cc:00:71:13", None, None)
    assert str((await _addresses(db_session))["10.71.0.13"].mac_address) == "aa:bb:cc:00:71:13"

    # And back.
    win.leases = {"10.71.0.13": RFC4361}
    await db_session.refresh(server)
    await _sync(db_session, server)
    lease = (await _leases(db_session))["10.71.0.13"]
    assert lease.mac_address is None and lease.iaid == 0x12345678
    assert (await _addresses(db_session))["10.71.0.13"].mac_address is None

    history = (await db_session.execute(select(DHCPLeaseHistory))).scalars().all()
    assert sorted((str(h.mac_address), h.iaid) for h in history) == [
        ("None", 0x12345678),
        ("aa:bb:cc:00:71:13", None),
    ]


@pytest.mark.asyncio
async def test_a_reservation_without_a_mac_is_named(
    db_session: AsyncSession, win: _Windows
) -> None:
    server, _ = await _world(db_session)
    await db_session.refresh(server)
    win.reservations = [{"ip_address": "10.71.0.51", "client_id": SHORT, "name": "printer"}]

    result = await _sync(db_session, server)

    assert len(result.warnings) == 1
    assert "10.71.0.51" in result.warnings[0] and SHORT in result.warnings[0]
