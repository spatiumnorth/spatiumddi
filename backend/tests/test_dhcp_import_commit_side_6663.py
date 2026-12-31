"""The commit side of the DHCP import.

#6663 — a subnet the import makes holds the router its scope hands out.
#6672 — a reservation or class the commit passes over is named.
#6674 — no lease-time set that Kea refuses is stored.
#6677 — Overwrite keeps what the file has no word for, and the preview says
what it changes.
"""

from __future__ import annotations

import json
import uuid
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.auth import User
from app.models.dhcp import (
    DHCPClientClass,
    DHCPPhoneProfile,
    DHCPPhoneProfileScope,
    DHCPPool,
    DHCPPXEProfile,
    DHCPScope,
    DHCPServerGroup,
    DHCPStaticAssignment,
)
from app.models.dns import DNSRecord, DNSServerGroup
from app.models.ipam import IPAddress, IPBlock, IPSpace, Subnet

pytestmark = pytest.mark.asyncio

CIDR = "10.83.5.0/27"


async def _estate(
    db: AsyncSession, *, subnet: bool = False, dns: bool = False, **subnet_fields: Any
) -> dict[str, Any]:
    user = User(
        username=f"u-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.com",
        display_name="T",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    group = DHCPServerGroup(name=f"g-{uuid.uuid4().hex[:6]}", description="")
    space = IPSpace(name=f"sp-{uuid.uuid4().hex[:6]}", description="")
    db.add_all([user, group, space])
    await db.flush()
    if dns:
        dns_group = DNSServerGroup(name=f"d-{uuid.uuid4().hex[:6]}")
        db.add(dns_group)
        await db.flush()
        space.dns_group_ids = [str(dns_group.id)]
    block = IPBlock(space_id=space.id, network="10.83.0.0/16", name="b")
    db.add(block)
    await db.flush()
    env: dict[str, Any] = {
        "h": {"Authorization": f"Bearer {create_access_token(str(user.id))}"},
        "group": str(group.id),
        "space": str(space.id),
        "block": str(block.id),
    }
    if subnet:
        row = Subnet(space_id=space.id, block_id=block.id, network=CIDR, name="s", **subnet_fields)
        db.add(row)
        await db.flush()
        env["subnet"] = str(row.id)
    await db.commit()
    return env


def _isc(body: str = "", *, routers: str | None = "10.83.5.1", top: str = "") -> str:
    router = f"option routers {routers};" if routers else ""
    return (
        f"{top}\n"
        "subnet 10.83.5.0 netmask 255.255.255.224 {\n"
        "  range 10.83.5.20 10.83.5.30;\n"
        f"  {router}\n"
        f"  {body}\n"
        "}\n"
    )


def _host(name: str, mac: str, ip: str) -> str:
    return f"host {name} {{ hardware ethernet {mac}; fixed-address {ip}; }}\n"


async def _preview(
    client: AsyncClient, env: dict[str, Any], conf: str, source: str = "isc"
) -> dict[str, Any]:
    resp = await client.post(
        f"/api/v1/dhcp/import/{source}/preview",
        headers=env["h"],
        files={"file": ("f.conf", conf.encode(), "text/plain")},
        data={"target_group_id": env["group"], "ipam_space_id": env["space"]},
    )
    assert resp.status_code == 200, resp.text
    return resp.json()


async def _commit(
    client: AsyncClient,
    env: dict[str, Any],
    plan: dict[str, Any],
    source: str = "isc",
    **extra: Any,
) -> dict[str, Any]:
    resp = await client.post(
        f"/api/v1/dhcp/import/{source}/commit",
        headers=env["h"],
        json={
            "target_group_id": env["group"],
            "ipam_space_id": env["space"],
            "ipam_block_id": env["block"],
            "plan": plan,
            **extra,
        },
    )
    assert resp.status_code == 200, resp.text
    result = resp.json()
    assert result["total_scopes_failed"] == 0, result
    return result


async def _import(
    client: AsyncClient, env: dict[str, Any], conf: str, source: str = "isc"
) -> tuple[dict[str, Any], dict[str, Any]]:
    plan = await _preview(client, env, conf, source)
    return plan, await _commit(client, env, plan, source)


async def _next(client: AsyncClient, env: dict[str, Any], subnet_id: str) -> str:
    resp = await client.get(f"/api/v1/ipam/subnets/{subnet_id}/next-ip-preview", headers=env["h"])
    assert resp.status_code == 200, resp.text
    return resp.json()["address"]


async def _rows(db: AsyncSession, subnet_id: str) -> dict[str, IPAddress]:
    rows = await db.scalars(
        select(IPAddress)
        .where(IPAddress.subnet_id == uuid.UUID(subnet_id))
        .execution_options(populate_existing=True)
    )
    return {str(r.address): r for r in rows}


async def _subnet(db: AsyncSession, subnet_id: str) -> Subnet:
    row = await db.get(Subnet, uuid.UUID(subnet_id), populate_existing=True)
    assert row is not None
    return row


def _said(body: dict[str, Any], *needles: str) -> list[str]:
    return [w for w in body["warnings"] if all(n in w for n in needles)]


# ── #6663 ────────────────────────────────────────────────────────────


async def test_the_new_subnet_holds_the_router(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    env = await _estate(db_session)
    _, result = await _import(client, env, _isc())
    sid = result["scopes"][0]["subnet_id"]

    assert str((await _subnet(db_session, sid)).gateway) == "10.83.5.1"
    rows = await _rows(db_session, sid)
    assert {a: r.status for a, r in rows.items()} == {
        "10.83.5.0": "network",
        "10.83.5.1": "reserved",
        "10.83.5.31": "broadcast",
    }
    assert await _next(client, env, sid) == "10.83.5.2"


async def test_further_routers_and_a_reservation_for_the_router(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    env = await _estate(db_session)
    conf = _isc(routers="10.83.5.1, 10.83.5.2") + _host("core", "02:00:00:00:00:01", "10.83.5.1")
    _, result = await _import(client, env, conf)
    sid = result["scopes"][0]["subnet_id"]

    rows = await _rows(db_session, sid)
    assert str((await _subnet(db_session, sid)).gateway) == "10.83.5.1"
    # The file's own reservation holds the first router's address.
    assert rows["10.83.5.1"].status == "static_dhcp"
    assert rows["10.83.5.1"].hostname == "core"
    assert rows["10.83.5.2"].status == "reserved"
    assert await _next(client, env, sid) == "10.83.5.3"
    assert not _said(result, "left as it is")


async def test_the_gateway_gets_its_ptr(db_session: AsyncSession, client: AsyncClient) -> None:
    env = await _estate(db_session, dns=True)
    space = await db_session.get(IPSpace, uuid.UUID(env["space"]))
    assert space is not None
    from app.models.dns import DNSZone

    zone = DNSZone(
        group_id=uuid.UUID(space.dns_group_ids[0]), name="lab.test.", zone_type="primary"
    )
    db_session.add(zone)
    await db_session.flush()
    space.dns_zone_id = str(zone.id)
    await db_session.commit()

    conf = _isc() + _host("pc", "02:00:00:00:00:02", "10.83.5.9")
    _, result = await _import(client, env, conf)
    rows = await _rows(db_session, result["scopes"][0]["subnet_id"])
    records = await db_session.scalars(
        select(DNSRecord.record_type).where(DNSRecord.ip_address_id == rows["10.83.5.1"].id)
    )
    assert list(records) == ["PTR"]


@pytest.mark.parametrize("gateway", [None, "10.83.5.4"])
async def test_an_existing_subnet_is_not_changed_and_that_is_said(
    db_session: AsyncSession, client: AsyncClient, gateway: str | None
) -> None:
    env = await _estate(db_session, subnet=True, gateway=gateway)
    plan, result = await _import(client, env, _isc())

    for body in (plan, result):
        [note] = _said(body, "10.83.5.1", "does not change an existing subnet")
        assert (f"has the gateway {gateway}" if gateway else "has no gateway") in note
        assert "Next available" in note
    subnet = await _subnet(db_session, env["subnet"])
    assert (str(subnet.gateway) if subnet.gateway else None) == gateway
    assert await _rows(db_session, env["subnet"]) == {}


@pytest.mark.parametrize(
    ("router", "why"),
    [
        ("10.99.0.1", "is outside 10.83.5.0/27"),
        ("10.83.5.31", "broadcast address"),
    ],
)
async def test_a_router_ipam_cannot_hold_is_named(
    db_session: AsyncSession, client: AsyncClient, router: str, why: str
) -> None:
    env = await _estate(db_session)
    plan, result = await _import(client, env, _isc(routers=router))
    assert _said(plan, router, why) and _said(result, router, why)
    sid = result["scopes"][0]["subnet_id"]
    assert (await _subnet(db_session, sid)).gateway is None

    # The subnet has the rows New Subnet makes, so a gateway set by hand gets one.
    resp = await client.put(
        f"/api/v1/ipam/subnets/{sid}", headers=env["h"], json={"gateway": "10.83.5.1"}
    )
    assert resp.status_code == 200, resp.text
    assert (await _rows(db_session, sid))["10.83.5.1"].status == "reserved"


async def test_a_router_inside_a_pool_is_named(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    env = await _estate(db_session)
    plan, result = await _import(client, env, _isc(routers="10.83.5.25"))
    for body in (plan, result):
        assert _said(body, "10.83.5.25", "is inside the pool")


async def test_next_available_passes_over_a_gateway_without_a_row(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    """A subnet an earlier import made has no rows, so Edit Subnet adds none."""
    env = await _estate(db_session, subnet=True)
    assert await _next(client, env, env["subnet"]) == "10.83.5.1"
    resp = await client.put(
        f"/api/v1/ipam/subnets/{env['subnet']}",
        headers=env["h"],
        json={"gateway": "10.83.5.1"},
    )
    assert resp.status_code == 200, resp.text
    assert await _next(client, env, env["subnet"]) == "10.83.5.2"
    resp = await client.post(
        f"/api/v1/ipam/subnets/{env['subnet']}/next",
        headers=env["h"],
        json={"hostname": "h"},
    )
    assert resp.status_code == 201, resp.text
    assert resp.json()["address"] == "10.83.5.2"


# ── #6672 ────────────────────────────────────────────────────────────


async def test_a_second_card_and_a_second_address_are_named(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    env = await _estate(db_session)
    conf = (
        _isc()
        + _host("wired", "02:00:00:00:00:11", "10.83.5.11")
        + _host("wifi", "02:00:00:00:00:12", "10.83.5.11")
        + _host("again", "02:00:00:00:00:11", "10.83.5.14")
        + _host("printer", "02:00:00:00:00:13", "10.83.5.13")
    )
    plan, result = await _import(client, env, conf)

    assert plan["total_reservations"] == 2 == result["total_reservations_created"]
    for body in (plan, result):
        [second] = _said(body, "02:00:00:00:00:12", "not imported")
        assert "wifi" in second and "already reserved for 02:00:00:00:00:11 (wired)" in second
        assert _said(body, "10.83.5.14", "already has the reservation 10.83.5.11")


async def test_a_plan_sent_with_duplicates_names_them_too(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    env = await _estate(db_session)
    plan = await _preview(client, env, _isc() + _host("a", "02:00:00:00:00:11", "10.83.5.11"))
    twin = {**plan["scopes"][0]["reservations"][0], "mac_address": "02:00:00:00:00:12"}
    plan["scopes"][0]["reservations"].append(twin)
    result = await _commit(client, env, plan)
    assert result["total_reservations_created"] == 1
    assert _said(result, "02:00:00:00:00:12", "not imported")


def _kea_class(test: str, **extra: Any) -> str:
    subnet: dict[str, Any] = {
        "subnet": CIDR,
        "valid-lifetime": 600,
        "pools": [{"pool": "10.83.5.20 - 10.83.5.30", "client-class": "phones"}],
    }
    return json.dumps(
        {
            "Dhcp4": {
                "client-classes": [{"name": "phones", "test": test, **extra}],
                "subnet4": [subnet],
            }
        }
    )


@pytest.mark.parametrize(("test", "verdict"), [("site-a", "same"), ("site-b", "different")])
async def test_a_class_the_group_already_has_is_named(
    db_session: AsyncSession, client: AsyncClient, test: str, verdict: str
) -> None:
    env = await _estate(db_session)
    db_session.add(
        DHCPClientClass(
            group_id=uuid.UUID(env["group"]),
            name="phones",
            match_expression="option[60].text == 'site-a'",
            options={},
        )
    )
    await db_session.commit()
    plan, result = await _import(client, env, _kea_class(f"option[60].text == '{test}'"), "kea")

    assert plan["client_classes"][0]["existing"] == verdict
    assert result["client_classes_created"] == 0
    for body in (plan, result):
        [note] = _said(body, "Client class 'phones' was not imported")
        if verdict == "different":
            assert "site-b" in note and "10.83.5.20 - 10.83.5.30" in note
        else:
            assert "with the same rule" in note


# ── #6674 ────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("top", "body", "expect"),
    [
        ("default-lease-time 86400;", "max-lease-time 3600;", (3600, None, 3600)),
        ("", "max-lease-time 7200;", (7200, None, 7200)),
        ("default-lease-time 86400;", "min-lease-time 172800;", (172800, 172800, None)),
        ("default-lease-time -1; max-lease-time -1;", "", (86400, None, None)),
        ("default-lease-time infinite;", "max-lease-time 7200;", (7200, None, 7200)),
        ("default-lease-time 4294967295;", "", (86400, None, None)),
        ("default-lease-time 600;", "min-lease-time 900; max-lease-time 300;", (900, 900, 900)),
        ("", "", (43200, None, None)),
    ],
)
async def test_isc_lease_times_are_stored_in_order(
    db_session: AsyncSession,
    client: AsyncClient,
    top: str,
    body: str,
    expect: tuple[int, int | None, int | None],
) -> None:
    env = await _estate(db_session)
    plan, result = await _import(client, env, _isc(body, top=top))
    scope = await db_session.get(DHCPScope, uuid.UUID(result["scopes"][0]["scope_id"]))
    assert scope is not None
    assert (scope.lease_time, scope.min_lease_time, scope.max_lease_time) == expect
    assert _said(plan, "lease time")


@pytest.mark.parametrize(
    ("extra", "expect"),
    [({"max-valid-lifetime": 14400}, (7200, 14400)), ({}, (7200, None))],
)
async def test_a_kea_file_without_a_lifetime_gets_keas(
    db_session: AsyncSession,
    client: AsyncClient,
    extra: dict[str, int],
    expect: tuple[int, int | None],
) -> None:
    env = await _estate(db_session)
    conf = json.dumps({"Dhcp4": {"subnet4": [{"subnet": CIDR, **extra}]}})
    plan, result = await _import(client, env, conf, "kea")
    scope = await db_session.get(DHCPScope, uuid.UUID(result["scopes"][0]["scope_id"]))
    assert scope is not None
    assert (scope.lease_time, scope.max_lease_time) == expect
    assert _said(plan, "Kea's own default", CIDR)


# ── #6677 ────────────────────────────────────────────────────────────


async def test_overwrite_keeps_what_the_file_has_no_word_for(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    env = await _estate(db_session)
    first = _isc("default-lease-time 3600; option domain-name-servers 192.0.2.53;")
    _, done = await _import(client, env, first)
    scope_id = uuid.UUID(done["scopes"][0]["scope_id"])
    group_id = uuid.UUID(env["group"])

    phone = DHCPPhoneProfile(group_id=group_id, name="desk phones", option_set=[])
    pxe = DHCPPXEProfile(group_id=group_id, name="lab boot", next_server="192.0.2.66")
    db_session.add_all([phone, pxe])
    await db_session.flush()
    db_session.add(DHCPPhoneProfileScope(profile_id=phone.id, scope_id=scope_id))
    scope = await db_session.get(DHCPScope, scope_id, populate_existing=True)
    assert scope is not None
    scope.pxe_profile_id = pxe.id
    kept = {
        "relay_addresses": ["198.51.100.1"],
        "is_active": False,
        "name": "Floor 3",
        "description": "by hand",
        "tags": {"site": "a"},
        "lease_cache_threshold": 0.25,
        "lease_cache_max_age": 60,
        "hostname_to_ipam_sync": "disabled",
        "dns_track_dynamic_leases": False,
        "ra_router_lifetime": 900,
    }
    for column, value in kept.items():
        setattr(scope, column, value)
    await db_session.commit()

    second = _isc("default-lease-time 7200;").replace("10.83.5.30", "10.83.5.28")
    plan = await _preview(client, env, second)
    [conflict] = plan["conflicts"]
    changes = " ".join(conflict["overwrite_changes"])
    assert "Lease time: 3600 becomes 7200." in changes
    assert "Options removed: dns-servers." in changes
    assert "Pools removed: 10.83.5.20 - 10.83.5.30." in changes
    assert "Pools added: 10.83.5.20 - 10.83.5.28." in changes
    stays = " ".join(conflict["overwrite_settings_kept"])
    for needle in ("stays disabled", "198.51.100.1", "desk phones", "lab boot", "name", "tags"):
        assert needle in stays, (needle, stays)

    result = await _commit(
        client, env, plan, conflict_actions={CIDR: {"action": "overwrite"}}, enable_scopes=True
    )
    assert result["scopes"][0]["action_taken"] == "overwrote"
    assert result["scopes"][0]["is_active"] is False

    scope = await db_session.get(DHCPScope, scope_id, populate_existing=True)
    assert scope is not None
    assert {column: getattr(scope, column) for column in kept} == kept
    assert scope.pxe_profile_id == pxe.id
    assert scope.lease_time == 7200
    assert "dns-servers" not in scope.options
    assert (
        await db_session.scalar(
            select(DHCPPhoneProfileScope.profile_id).where(
                DHCPPhoneProfileScope.scope_id == scope_id
            )
        )
        == phone.id
    )
    pools = await db_session.scalars(select(DHCPPool.end_ip).where(DHCPPool.scope_id == scope_id))
    assert [str(p) for p in pools] == ["10.83.5.28"]


async def test_overwrite_replaces_the_reservations(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    env = await _estate(db_session)
    _, done = await _import(client, env, _isc() + _host("a", "02:00:00:00:00:11", "10.83.5.11"))
    plan = await _preview(client, env, _isc() + _host("b", "02:00:00:00:00:12", "10.83.5.12"))
    [conflict] = plan["conflicts"]
    assert "Reservations removed: 10.83.5.11." in conflict["overwrite_changes"]
    assert "Reservations added: 10.83.5.12." in conflict["overwrite_changes"]
    result = await _commit(client, env, plan, conflict_actions={CIDR: {"action": "overwrite"}})
    assert result["scopes"][0]["scope_id"] == done["scopes"][0]["scope_id"]
    macs = await db_session.scalars(
        select(DHCPStaticAssignment.mac_address).where(
            DHCPStaticAssignment.scope_id == uuid.UUID(done["scopes"][0]["scope_id"])
        )
    )
    assert [str(m) for m in macs] == ["02:00:00:00:00:12"]


async def test_overwrite_keeps_what_the_file_cannot_say_about_pools_and_reservations(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    env = await _estate(db_session)
    conf = _isc() + _host("a", "02:00:00:00:00:11", "10.83.5.11")
    _, done = await _import(client, env, conf)
    scope_id = uuid.UUID(done["scopes"][0]["scope_id"])
    pool = await db_session.scalar(select(DHCPPool).where(DHCPPool.scope_id == scope_id))
    static = await db_session.scalar(
        select(DHCPStaticAssignment).where(DHCPStaticAssignment.scope_id == scope_id)
    )
    assert pool is not None and static is not None
    pool.name, pool.lease_time_override = "desks", 600
    pool.options_override = {"domain-name": "pool.example"}
    static.description, static.tags = "by hand", {"site": "a"}
    static.options_override = {"domain-name": "host.example"}
    await db_session.commit()

    plan = await _preview(client, env, conf)
    [conflict] = plan["conflicts"]
    assert "Reservations changed: 10.83.5.11 (options)." in conflict["overwrite_changes"]
    stays = " ".join(conflict["overwrite_settings_kept"])
    assert "keep their name, lease time and options" in stays
    assert "keep their description and tags" in stays
    await _commit(client, env, plan, conflict_actions={CIDR: {"action": "overwrite"}})

    db_session.expire_all()
    pool = await db_session.scalar(select(DHCPPool).where(DHCPPool.scope_id == scope_id))
    static = await db_session.scalar(
        select(DHCPStaticAssignment).where(DHCPStaticAssignment.scope_id == scope_id)
    )
    assert pool is not None and static is not None
    assert (pool.name, pool.lease_time_override) == ("desks", 600)
    assert pool.options_override == {"domain-name": "pool.example"}
    assert (static.description, static.tags) == ("by hand", {"site": "a"})
    assert static.options_override is None

    # The same file again changes nothing, and the preview says nothing changes.
    plan = await _preview(client, env, conf)
    assert plan["conflicts"][0]["overwrite_changes"] == []


async def test_an_ipv6_range_spelled_long_is_not_a_change(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    env = await _estate(db_session)
    block = IPBlock(space_id=uuid.UUID(env["space"]), network="2001:db8::/32", name="v6")
    db_session.add(block)
    await db_session.commit()
    env["block"] = str(block.id)
    conf = json.dumps(
        {
            "Dhcp6": {
                "valid-lifetime": 7200,
                "subnet6": [
                    {
                        "subnet": "2001:db8:5::/64",
                        "pools": [{"pool": "2001:DB8:5:0::10 - 2001:DB8:5:0::20"}],
                    }
                ],
            }
        }
    )
    await _import(client, env, conf, "kea")
    plan = await _preview(client, env, conf, "kea")
    assert plan["conflicts"][0]["overwrite_changes"] == []


@pytest.mark.parametrize("block", ["shared-network lab", "group"])
async def test_a_blocks_default_lease_time_is_not_reported_as_missing(
    db_session: AsyncSession, client: AsyncClient, block: str
) -> None:
    env = await _estate(db_session)
    conf = f"{block} {{\n default-lease-time 600;\n {_isc()} }}\n"
    plan = await _preview(client, env, conf)
    assert plan["scopes"][0]["lease_time"] == 600
    assert not _said(plan, "No default-lease-time")
