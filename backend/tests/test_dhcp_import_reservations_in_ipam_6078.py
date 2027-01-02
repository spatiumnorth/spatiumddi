"""#6078 — an imported DHCP reservation's address is held in IPAM.

The importer stored the reservations and no IPAM row, so the address read as
free and Allocate IP handed it to a second host. The commit now makes the row
the static form makes, without taking over one that says something else, and
the allocators treat a live reservation as holding its address with or without
a row.
"""

from __future__ import annotations

import asyncio
import json
import uuid
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import event, select
from sqlalchemy.engine import Engine
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.db import get_db
from app.main import app
from app.models.auth import User
from app.models.dhcp import DHCPScope, DHCPServerGroup, DHCPStaticAssignment
from app.models.dns import DNSRecord, DNSServerGroup, DNSZone
from app.models.ipam import IPAddress, IPBlock, IPSpace, Subnet
from tests.conftest import _TestSessionLocal

pytestmark = pytest.mark.asyncio

CIDR = "10.71.5.0/29"  # hosts .1 - .6


async def _estate(db: AsyncSession, *, dns: bool = False) -> dict[str, Any]:
    user = User(
        username=f"u-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.com",
        display_name="T",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    group = DHCPServerGroup(name=f"g-{uuid.uuid4().hex[:6]}", description="")
    other = DHCPServerGroup(name=f"g-{uuid.uuid4().hex[:6]}", description="")
    space = IPSpace(name=f"sp-{uuid.uuid4().hex[:6]}", description="")
    db.add_all([user, group, other, space])
    await db.flush()
    block = IPBlock(space_id=space.id, network="10.71.0.0/16", name="b")
    db.add(block)
    await db.flush()
    subnet = Subnet(space_id=space.id, block_id=block.id, network=CIDR, name="s")
    zone = None
    if dns:
        dns_group = DNSServerGroup(name=f"d-{uuid.uuid4().hex[:6]}")
        db.add(dns_group)
        await db.flush()
        zone = DNSZone(group_id=dns_group.id, name="lab.test.", zone_type="primary")
        db.add(zone)
        await db.flush()
        subnet.dns_inherit_settings = False
        subnet.dns_group_ids = [str(dns_group.id)]
        subnet.dns_zone_id = str(zone.id)
    db.add(subnet)
    await db.commit()
    return {
        "h": {"Authorization": f"Bearer {create_access_token(str(user.id))}"},
        "group": str(group.id),
        "other": str(other.id),
        "space": str(space.id),
        "subnet": str(subnet.id),
        "zone": zone.id if zone else None,
    }


def _res(ip: str, mac: str, hostname: str = "") -> dict[str, str]:
    out = {"ip-address": ip, "hw-address": mac}
    if hostname:
        out["hostname"] = hostname
    return out


async def _import(
    client: AsyncClient,
    env: dict[str, Any],
    reservations: list[dict[str, str]],
    *,
    group: str | None = None,
    action: str | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    conf = json.dumps({"Dhcp4": {"subnet4": [{"subnet": CIDR, "reservations": reservations}]}})
    preview = await client.post(
        "/api/v1/dhcp/import/kea/preview",
        headers=env["h"],
        files={"file": ("kea.conf", conf.encode(), "application/json")},
        data={"target_group_id": group or env["group"], "ipam_space_id": env["space"]},
    )
    assert preview.status_code == 200, preview.text
    resp = await client.post(
        "/api/v1/dhcp/import/kea/commit",
        headers=env["h"],
        json={
            "target_group_id": group or env["group"],
            "ipam_space_id": env["space"],
            "plan": preview.json(),
            "conflict_actions": {CIDR: {"action": action}} if action else {},
        },
    )
    assert resp.status_code == 200, resp.text
    return preview.json(), resp.json()


async def _rows(client: AsyncClient, env: dict[str, Any]) -> dict[str, dict[str, Any]]:
    resp = await client.get(f"/api/v1/ipam/subnets/{env['subnet']}/addresses", headers=env["h"])
    assert resp.status_code == 200, resp.text
    return {r["address"]: r for r in resp.json()}


async def _create(
    client: AsyncClient, env: dict[str, Any], address: str, **extra: Any
) -> tuple[int, str]:
    resp = await client.post(
        f"/api/v1/ipam/subnets/{env['subnet']}/addresses",
        headers=env["h"],
        json={"address": address, "hostname": "someone-else", "force": True, **extra},
    )
    return resp.status_code, resp.text


async def _scope_of(db: AsyncSession, group: str) -> DHCPScope:
    return (
        await db.execute(select(DHCPScope).where(DHCPScope.group_id == uuid.UUID(group)))
    ).scalar_one()


async def test_imported_reservation_has_an_ipam_address_and_dns(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    env = await _estate(db_session, dns=True)

    preview, result = await _import(
        client, env, [_res("10.71.5.1", "02:00:00:00:05:01", "printer")]
    )

    assert any(
        w.startswith("On commit: ") and "1 new" in w and "lab.test" in w
        for w in preview["warnings"]
    ), preview["warnings"]
    assert not any(w.startswith("On commit: ") for w in result["warnings"]), result["warnings"]
    assert any("1 reservation address(es) recorded" in w for w in result["warnings"])
    row = (await _rows(client, env))["10.71.5.1"]
    assert (row["status"], row["hostname"]) == ("static_dhcp", "printer")
    assert row["static_assignment_id"] is not None
    st = (await db_session.execute(select(DHCPStaticAssignment))).scalar_one()
    assert str(st.ip_address_id) == row["id"]
    records = await db_session.scalars(
        select(DNSRecord).where(DNSRecord.zone_id == env["zone"], DNSRecord.record_type == "A")
    )
    assert [(r.name, r.value) for r in records] == [("printer", "10.71.5.1")]
    subnet = (await client.get(f"/api/v1/ipam/subnets/{env['subnet']}", headers=env["h"])).json()
    assert subnet["allocated_ips"] == 1


async def test_allocators_skip_a_reservation_with_no_ipam_row(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    """The state an install that imported before the fix is in."""
    env = await _estate(db_session)
    other = await _estate(db_session)  # another subnet's reservations hold nothing here
    await _import(client, env, [_res("10.71.5.1", "02:00:00:00:05:01", "printer")])
    for row in (await db_session.scalars(select(IPAddress))).all():
        await db_session.delete(row)
    await db_session.commit()
    base = f"/api/v1/ipam/subnets/{env['subnet']}"

    peek = await client.get(f"{base}/next-ip-preview", headers=env["h"])
    assert peek.json()["address"] == "10.71.5.2", peek.text
    peek = await client.get(
        f"/api/v1/ipam/subnets/{other['subnet']}/next-ip-preview", headers=other["h"]
    )
    assert peek.json()["address"] == "10.71.5.1", peek.text

    code, text = await _create(client, env, "10.71.5.1")
    assert code == 409 and "held by a DHCP reservation" in text, text
    assert "05:01" not in text and "printer" not in text
    code, text = await _create(client, env, "10.71.5.1", mac_address="02:00:00:00:05:99")
    assert code == 409, text

    bulk = await client.post(
        f"{base}/bulk-allocate",
        headers=env["h"],
        json={
            "range_start": "10.71.5.1",
            "range_end": "10.71.5.2",
            "hostname_template": "h-{n}",
            "on_collision": "skip",
        },
    )
    assert bulk.status_code == 200, bulk.text
    assert (bulk.json()["created"], bulk.json()["skipped_in_use"]) == (1, 1)

    nxt = await client.post(f"{base}/next", headers=env["h"], json={"hostname": "n", "force": True})
    assert nxt.json()["address"] == "10.71.5.3", nxt.text

    # The reservation's own row can still be made by hand.
    code, text = await _create(client, env, "10.71.5.1", mac_address="02-00-00-00-05-01")
    assert code == 201, text


async def test_a_trashed_scope_holds_nothing(db_session: AsyncSession, client: AsyncClient) -> None:
    env = await _estate(db_session)
    await _import(client, env, [_res("10.71.5.1", "02:00:00:00:05:01")])
    scope = await _scope_of(db_session, env["group"])
    gone = await client.delete(f"/api/v1/dhcp/scopes/{scope.id}", headers=env["h"])
    assert gone.status_code == 204, gone.text

    code, text = await _create(client, env, "10.71.5.1")
    assert code == 201, text


async def test_import_leaves_a_different_ipam_address_as_it_is(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    env = await _estate(db_session)
    for ip, extra in (
        ("10.71.5.1", {"hostname": "file-server", "description": "mine"}),
        ("10.71.5.2", {"hostname": "cam", "mac_address": "02:00:00:00:05:aa"}),
        ("10.71.5.3", {"hostname": "held", "status": "reserved"}),
        ("10.71.5.4", {"hostname": "Same", "description": "keep"}),
    ):
        code, text = await _create(client, env, ip, **extra)
        assert code == 201, text
    before = await _rows(client, env)

    preview, result = await _import(
        client,
        env,
        [
            _res("10.71.5.1", "02:00:00:00:05:01", "printer"),
            _res("10.71.5.2", "02:00:00:00:05:02", "cam"),
            _res("10.71.5.3", "02:00:00:00:05:03", "held"),
            _res("10.71.5.4", "02:00:00:00:05:04", "same"),
        ],
    )

    assert result["total_reservations_created"] == 4
    after = await _rows(client, env)
    for ip in ("10.71.5.1", "10.71.5.2", "10.71.5.3"):
        for key in ("status", "hostname", "mac_address", "description", "static_assignment_id"):
            assert after[ip][key] == before[ip][key], (ip, key)
        for warnings in (preview["warnings"], result["warnings"]):
            assert any(ip in w and "left as it is" in w for w in warnings), (ip, warnings)
    # A row that agrees becomes the reservation's, keeping what the operator wrote.
    assert after["10.71.5.4"]["status"] == "static_dhcp"
    assert after["10.71.5.4"]["description"] == "keep"
    # Counted in the summary, not a note per address: an import can hold thousands.
    assert not any("changed to match" in w for w in result["warnings"]), result["warnings"]


async def test_move_between_groups_keeps_the_address(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    env = await _estate(db_session)
    res = [_res("10.71.5.1", "02:00:00:00:05:01", "printer")]
    await _import(client, env, res)
    await _import(client, env, res, group=env["other"])
    old = await _scope_of(db_session, env["group"])

    gone = await client.delete(f"/api/v1/dhcp/scopes/{old.id}", headers=env["h"])
    assert gone.status_code == 204, gone.text

    row = (await _rows(client, env))["10.71.5.1"]
    assert (row["status"], row["hostname"]) == ("static_dhcp", "printer")
    code, _ = await _create(client, env, "10.71.5.1")
    assert code == 409


async def test_overwrite_keeps_what_the_operator_wrote(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    env = await _estate(db_session)
    res = [_res("10.71.5.1", "02:00:00:00:05:01", "printer")]
    await _import(client, env, res)
    row = (await _rows(client, env))["10.71.5.1"]
    edited = await client.put(
        f"/api/v1/ipam/addresses/{row['id']}",
        headers=env["h"],
        json={"description": "second floor"},
    )
    assert edited.status_code == 200, edited.text

    await _import(client, env, res, action="overwrite")

    after = (await _rows(client, env))["10.71.5.1"]
    assert (after["status"], after["description"]) == ("static_dhcp", "second floor")


async def test_copilot_refuses_a_reserved_address(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    from app.services.ai.operations import (  # noqa: PLC0415
        CreateIPAddressArgs,
        _apply_create_ip_address,
    )

    env = await _estate(db_session)
    await _import(client, env, [_res("10.71.5.1", "02:00:00:00:05:01")])
    for row in (await db_session.scalars(select(IPAddress))).all():
        await db_session.delete(row)
    await db_session.commit()
    user = (await db_session.scalars(select(User))).first()

    with pytest.raises(ValueError, match="held by a DHCP reservation"):
        await _apply_create_ip_address(
            db_session,
            user,
            CreateIPAddressArgs(subnet_id=env["subnet"], address="10.71.5.1"),
        )


@pytest.mark.parametrize("action", [None, "overwrite"])
async def test_commit_takes_the_audit_lock_after_the_addresses(
    db_session: AsyncSession, client: AsyncClient, action: str | None
) -> None:
    """The audit-chain lock stops every audited write until commit, so a large
    import must not hold it while it writes the addresses."""
    env = await _estate(db_session, dns=True)
    res = [_res(f"10.71.5.{i}", f"02:00:00:00:05:0{i}", f"h{i}") for i in range(1, 4)]
    if action:
        await _import(client, env, res)
    statements: list[str] = []

    def _record(_conn: Any, _cur: Any, statement: str, *_: Any) -> None:
        statements.append(statement)

    event.listen(Engine, "before_cursor_execute", _record)
    try:
        await _import(client, env, res, action=action)
    finally:
        event.remove(Engine, "before_cursor_execute", _record)

    # The chain lock has one key; the gates taken earlier (#6208, #6396) have two
    # or are shared.
    locked = next(
        i for i, q in enumerate(statements) if "pg_advisory_xact_lock(" in q and "," not in q
    )
    written = max(
        i
        for i, q in enumerate(statements)
        if q.startswith(("INSERT INTO ip_address ", "UPDATE ip_address "))
    )
    assert written < locked


async def test_missing_reverse_zones_are_made_without_breaking_the_lock_order(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    """A /23 needs two reverse zones, and making them audits them: the zones
    that exist must be locked before that (the suite's lock-order guards fail
    this test otherwise)."""
    env = await _estate(db_session, dns=True)
    subnet = await db_session.get(Subnet, uuid.UUID(env["subnet"]))
    assert subnet is not None
    subnet.network = "10.71.6.0/23"
    await db_session.commit()
    conf = {
        "Dhcp4": {
            "subnet4": [
                {
                    "subnet": "10.71.6.0/23",
                    "reservations": [
                        _res("10.71.6.1", "02:00:00:00:06:01", "near"),
                        _res("10.71.7.9", "02:00:00:00:07:09", "far"),
                    ],
                }
            ]
        }
    }
    preview = await client.post(
        "/api/v1/dhcp/import/kea/preview",
        headers=env["h"],
        files={"file": ("kea.conf", json.dumps(conf).encode(), "application/json")},
        data={"target_group_id": env["group"], "ipam_space_id": env["space"]},
    )
    assert preview.status_code == 200, preview.text
    resp = await client.post(
        "/api/v1/dhcp/import/kea/commit",
        headers=env["h"],
        json={
            "target_group_id": env["group"],
            "ipam_space_id": env["space"],
            "plan": preview.json(),
            "conflict_actions": {},
        },
    )
    assert resp.status_code == 200, resp.text
    assert sorted(await _rows(client, env)) == ["10.71.6.1", "10.71.7.9"]


async def test_overwrite_keeps_the_row_and_what_hangs_off_it(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    """A delete-and-recreate would take the address's aliases with it."""
    env = await _estate(db_session, dns=True)
    await _import(client, env, [_res("10.71.5.1", "02:00:00:00:05:01", "printer")])
    row = (await _rows(client, env))["10.71.5.1"]
    alias = await client.post(
        f"/api/v1/ipam/addresses/{row['id']}/aliases",
        headers=env["h"],
        json={"name": "lp", "record_type": "CNAME"},
    )
    assert alias.status_code == 201, alias.text

    # The same address and MAC, under a new name.
    preview, result = await _import(
        client, env, [_res("10.71.5.1", "02:00:00:00:05:01", "plotter")], action="overwrite"
    )

    assert any("0 new, 1 already there" in w for w in preview["warnings"]), preview["warnings"]
    assert any("0 new, 1 already there" in w for w in result["warnings"]), result["warnings"]
    after = (await _rows(client, env))["10.71.5.1"]
    assert (after["id"], after["hostname"]) == (row["id"], "plotter")
    st = (await db_session.execute(select(DHCPStaticAssignment))).scalar_one()
    assert (after["static_assignment_id"], str(st.ip_address_id)) == (str(st.id), row["id"])
    records = await db_session.scalars(
        select(DNSRecord).where(
            DNSRecord.zone_id == env["zone"], DNSRecord.record_type.in_(["A", "CNAME"])
        )
    )
    assert sorted((r.name, r.record_type) for r in records) == [("lp", "CNAME"), ("plotter", "A")]


async def test_a_host_recorded_during_the_commit_is_left_alone(
    db_session: AsyncSession, client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A large import runs for minutes after it has read the subnet's rows."""
    from app.services.dhcp_import import commit as commit_module  # noqa: PLC0415

    env = await _estate(db_session)
    real = commit_module._rows_by_address
    reads: list[uuid.UUID] = []

    async def _read_then_someone_allocates(db: AsyncSession, subnet_id: uuid.UUID) -> Any:
        rows = await real(db, subnet_id)
        reads.append(subnet_id)
        if len(reads) == 2:  # the preview's read, then the commit's
            async with AsyncSession(db_session.bind) as elsewhere:
                elsewhere.add(
                    IPAddress(
                        subnet_id=subnet_id,
                        address="10.71.5.1",
                        status="allocated",
                        hostname="newhost",
                        mac_address="02:00:00:00:05:99",
                    )
                )
                await elsewhere.commit()
        return rows

    monkeypatch.setattr(commit_module, "_rows_by_address", _read_then_someone_allocates)

    _, result = await _import(client, env, [_res("10.71.5.1", "02:00:00:00:05:01", "printer")])

    row = (await _rows(client, env))["10.71.5.1"]
    assert (row["status"], row["hostname"], row["mac_address"]) == (
        "allocated",
        "newhost",
        "02:00:00:00:05:99",
    )
    assert any("10.71.5.1" in w and "left as it is" in w for w in result["warnings"])
    assert any("0 reservation address(es) recorded" in w for w in result["warnings"])


async def test_an_allocation_waiting_on_the_subnet_does_not_break_the_import(
    db_session: AsyncSession, client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Allocate next in a subnet mid-import waits, then both succeed."""
    from app.services.dhcp_import import commit as commit_module  # noqa: PLC0415

    env = await _estate(db_session, dns=True)

    async def _own_session() -> Any:
        async with _TestSessionLocal() as session:
            yield session

    app.dependency_overrides[get_db] = _own_session  # two real transactions
    real = commit_module.upsert_ipam_for_static
    waiting: list[asyncio.Task[Any]] = []

    async def _upsert_then_someone_allocates(*args: Any, **kwargs: Any) -> str | None:
        out = await real(*args, **kwargs)
        if not waiting:
            url = f"/api/v1/ipam/subnets/{env['subnet']}/next"
            body = {"hostname": "n", "force": True}
            waiting.append(asyncio.create_task(client.post(url, headers=env["h"], json=body)))
            await asyncio.sleep(2)
        return out

    monkeypatch.setattr(commit_module, "upsert_ipam_for_static", _upsert_then_someone_allocates)

    _, result = await _import(client, env, [_res("10.71.5.1", "02:00:00:00:05:01", "a")])
    allocated = await asyncio.wait_for(waiting[0], 30)

    assert result["total_scopes_failed"] == 0, result
    assert allocated.status_code == 201, allocated.text
    assert allocated.json()["address"] == "10.71.5.2"
