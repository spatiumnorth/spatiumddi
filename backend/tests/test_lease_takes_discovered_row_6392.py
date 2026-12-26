"""A lease takes over the ``discovered`` row of its address (#6392).

A discovery sweep, the SNMP ARP poll and the L2 sniffer make such a row for an
address they see. A lease left it alone, as it leaves a row an operator made,
so the device had no IPAM mirror and no DNS name.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.audit import AuditLog
from app.models.auth import User
from app.models.feature_module import FeatureModule
from app.models.ipam import IPAddress, Subnet
from app.services.dhcp import pull_leases
from app.services.feature_modules import invalidate_cache
from tests.test_dhcp_hostname_to_ipam_sync_2269 import _StubDriver
from tests.test_dhcp_lease_peer_guard import IP as _PULL_IP
from tests.test_dhcp_lease_peer_guard import MAC as _PULL_MAC
from tests.test_dhcp_lease_peer_guard import _pair
from tests.test_lease_events_ddns_moved_client_6294 import _end, _grant, _records, _send
from tests.test_lease_events_insert_order_3480 import _ddns_subnet, _two_agents
from tests.test_lease_events_trashed_scope_3733 import (
    concurrent_client,  # noqa: F401 — the fixture, shared
)

_IP = "10.31.1.11"
_MAC = "aa:bb:cc:63:92:01"


async def _found(db: AsyncSession, subnet: Subnet, **fields: Any) -> None:
    """The row a discovery sweep makes."""
    values: dict[str, Any] = {
        "status": "discovered",
        "last_seen_at": datetime.now(UTC) - timedelta(hours=1),
        "last_seen_method": "ping",
        **fields,
    }
    db.add(IPAddress(subnet_id=subnet.id, address=_IP, **values))
    await db.commit()


async def _row(db: AsyncSession) -> IPAddress:
    return (
        await db.execute(
            select(IPAddress)
            .where(IPAddress.address == _IP)
            .execution_options(populate_existing=True)
        )
    ).scalar_one()


async def _setup(client: AsyncClient, db: AsyncSession) -> tuple[Any, Subnet]:
    subnet, _block = await _ddns_subnet(db)
    server, _ = await _two_agents(db, [subnet])
    return server, subnet


def _lease(**extra: Any) -> dict[str, Any]:
    return _grant(_IP, "laptop", mac=_MAC, **extra)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "found",
    [
        {},
        {"mac_address": "aa:bb:cc:00:00:99"},
        # What the reverse-DNS sweep wrote on it.
        {"hostname": "oldname", "description": "oldname.corp.example"},
    ],
    ids=["sweep", "another-mac", "reverse-dns-name"],
)
async def test_a_lease_takes_a_discovered_row_and_names_it(
    concurrent_client: AsyncClient,  # noqa: F811
    db_session: AsyncSession,
    found: dict[str, Any],
) -> None:
    server, subnet = await _setup(concurrent_client, db_session)
    await _found(db_session, subnet, **found)
    await _send(concurrent_client, server, _lease())

    row = await _row(db_session)
    assert (row.status, row.auto_from_lease, row.hostname) == ("dhcp", True, "laptop")
    assert str(row.mac_address) == _MAC
    records = await _records(db_session)
    assert ("A", "laptop", _IP) in records
    assert [n for t, n, _v in records if t == "PTR"] == ["11"]


@pytest.mark.asyncio
async def test_a_row_taken_over_goes_with_its_lease(
    concurrent_client: AsyncClient,  # noqa: F811
    db_session: AsyncSession,
) -> None:
    server, subnet = await _setup(concurrent_client, db_session)
    await _found(db_session, subnet)
    await _send(concurrent_client, server, _lease())
    await _send(concurrent_client, server, _end(_IP, "laptop", mac=_MAC))
    assert (await db_session.execute(select(IPAddress))).scalars().all() == []
    assert await _records(db_session) == []


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "found",
    [
        {"user_modified_at": datetime.now(UTC)},
        {"hostname": "typed-name"},
        {"description": "the printer in room 4"},
        {"hostname": "printer", "description": "the printer in room 4"},
        {"tags": {"keep": "yes"}},
        {"custom_fields": {"asset": "17"}},
        {"role": "vip"},
        {"status": "allocated"},
        {"status": "reserved"},
        # A MAC on a row nothing has seen came from a person.
        {"mac_address": "aa:bb:cc:00:00:99", "last_seen_at": None},
    ],
    ids=lambda f: "-".join(f),
)
async def test_a_row_with_something_of_an_operators_on_it_is_left_alone(
    concurrent_client: AsyncClient,  # noqa: F811
    db_session: AsyncSession,
    found: dict[str, Any],
) -> None:
    server, subnet = await _setup(concurrent_client, db_session)
    await _found(db_session, subnet, **found)
    before = await _row(db_session)
    kept = (before.status, before.hostname, before.description, before.mac_address)
    await _send(concurrent_client, server, _lease())

    row = await _row(db_session)
    assert (row.status, row.hostname, row.description, row.mac_address) == kept
    assert not row.auto_from_lease
    assert await _records(db_session) == []


@pytest.mark.asyncio
async def test_a_device_the_l2_sniffer_saw_first_gets_its_name(
    concurrent_client: AsyncClient,  # noqa: F811
    db_session: AsyncSession,
) -> None:
    server, _subnet = await _setup(concurrent_client, db_session)
    db_session.add(FeatureModule(id="security.new_device_watch", enabled=True))
    await db_session.commit()
    invalidate_cache()
    r = await concurrent_client.post(
        "/api/v1/dhcp/agents/mac-sightings",
        headers={"x-test-server": str(server.id)},
        json={"sightings": [{"mac_address": _MAC, "ip_address": _IP}]},
    )
    assert r.status_code == 200, r.text
    assert (await _row(db_session)).status == "discovered"

    await _send(concurrent_client, server, _lease())
    row = await _row(db_session)
    assert (row.status, row.hostname) == ("dhcp", "laptop")
    assert ("A", "laptop", _IP) in await _records(db_session)


@pytest.mark.asyncio
@pytest.mark.parametrize("edited", [False, True])
async def test_the_windows_lease_pull_takes_a_discovered_row_too(
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    edited: bool,
) -> None:
    server, _other, _scope, subnet, mirror = await _pair(db_session)
    mirror.status = "discovered"
    mirror.auto_from_lease = False
    mirror.user_modified_at = datetime.now(UTC) if edited else None
    mirror.last_seen_at = datetime.now(UTC)
    await db_session.commit()
    driver = _StubDriver([{"ip_address": _PULL_IP, "mac_address": _PULL_MAC, "hostname": "win"}])
    monkeypatch.setattr(pull_leases, "get_driver", lambda _name: driver)
    monkeypatch.setattr(pull_leases, "is_agentless", lambda _name: True)

    await pull_leases.pull_leases_from_server(db_session, server, apply=True)
    await db_session.commit()

    await db_session.refresh(mirror)
    expected = ("discovered", False, None) if edited else ("dhcp", True, "win")
    assert (mirror.status, mirror.auto_from_lease, mirror.hostname) == expected


@pytest.mark.asyncio
async def test_a_row_a_person_touched_and_emptied_again_is_left_alone(
    concurrent_client: AsyncClient,  # noqa: F811
    db_session: AsyncSession,
) -> None:
    """Bulk edit stamps no ``user_modified_at``. A tag added and removed again
    leaves nothing on the row, but the audit log says a person had it."""
    server, subnet = await _setup(concurrent_client, db_session)
    await _found(db_session, subnet)
    row = await _row(db_session)
    user = User(username="op", email="op@example.test", display_name="op", hashed_password="x")
    db_session.add(user)
    await db_session.flush()
    db_session.add(
        AuditLog(
            user_id=user.id,
            user_display_name="op",
            auth_source="local",
            action="update",
            resource_type="ip_address",
            resource_id=str(row.id),
            resource_display=_IP,
            result="success",
        )
    )
    await db_session.commit()

    await _send(concurrent_client, server, _lease())

    assert (await _row(db_session)).status == "discovered"
    assert await _records(db_session) == []


@pytest.mark.asyncio
async def test_the_windows_lease_pull_reads_discovered_rows_once(
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Thousands of swept rows must not cost a set of queries each."""
    server, _other, _scope, subnet, _mirror = await _pair(db_session)
    wire = []
    for n in range(100, 140):
        address = f"10.40.0.{n}"
        db_session.add(
            IPAddress(
                subnet_id=subnet.id,
                address=address,
                status="discovered",
                last_seen_at=datetime.now(UTC),
            )
        )
        wire.append({"ip_address": address, "mac_address": f"aa:bb:cc:00:01:{n:02x}"})
    await db_session.commit()
    monkeypatch.setattr(pull_leases, "get_driver", lambda _name: _StubDriver(wire))
    monkeypatch.setattr(pull_leases, "is_agentless", lambda _name: True)
    calls: list[int] = []
    real = pull_leases.discovered_rows_a_lease_may_take

    async def _counted(db: Any, rows: list[IPAddress]) -> set[Any]:
        calls.append(len(rows))
        return await real(db, rows)

    monkeypatch.setattr(pull_leases, "discovered_rows_a_lease_may_take", _counted)
    await pull_leases.pull_leases_from_server(db_session, server, apply=True)
    await db_session.commit()

    assert len(calls) == 1
    taken = await db_session.scalar(
        select(func.count()).select_from(IPAddress).where(IPAddress.status == "dhcp")
    )
    assert taken >= len(wire)
