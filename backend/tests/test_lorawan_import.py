"""LoRaWAN gateway CSV import, EUI search and published DevAddr vectors (#4747)."""

from __future__ import annotations

import importlib

import pytest
from httpx import AsyncClient
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.audit import AuditLog
from app.models.lorawan import LoRaWANGateway
from app.services.ai.tools.lorawan import FindLoRaWANGatewaysArgs, find_lorawan_gateways
from app.services.lorawan.registry import netid_prefix_range
from tests._tenancy_helpers import make_side
from tests.test_lorawan import (
    _auth,
    _make_ip,
    _make_subnet,
    _make_superadmin,
    _make_user_with_perm,
)

PREVIEW = "/api/v1/lorawan/gateways/import/preview"
COMMIT = "/api/v1/lorawan/gateways/import/commit"

_MAP = {
    "gateway_eui": "EUI",
    "address": "IP",
    "name": "Name",
    "channel_plan": "Plan",
    "port": "Port",
}


# The DevAddr / NetID / NwkAddr test table of The Things Stack v3.33,
# pkg/types/devaddr_test.go, one published example per NetID Type. The
# layout they encode is LoRa Alliance Backend Interfaces (TS002) section
# 14, "DevAddr Assignment".
@pytest.mark.parametrize(
    ("netid", "devaddr", "nwkaddr", "nwkaddr_bits"),
    [
        (0x00001F, 0x3EFFFF42, 0x00FFFF42, 25),
        (0x20001F, 0x9FFFFF42, 0xFFFF42, 24),
        (0x4000FF, 0xCFFFFF42, 0x0FFF42, 20),
        (0x6001FE, 0xE3FCFF42, 0x00FF42, 17),
        (0x8001FF, 0xF0FFFF42, 0x7F42, 15),
        (0xA000FF, 0xF81FFF42, 0x1F42, 13),
        (0xC000FF, 0xFC03FF42, 0x0342, 10),
        (0xE1FFFF, 0xFEFFFFC2, 0x42, 7),
    ],
    ids=[f"type{i}" for i in range(8)],
)
def test_published_devaddr_for_every_netid_type(
    netid: int, devaddr: int, nwkaddr: int, nwkaddr_bits: int
) -> None:
    start, end = netid_prefix_range(netid)
    assert start + nwkaddr == devaddr
    assert end - start + 1 == 2**nwkaddr_bits


async def _count(db: AsyncSession) -> int:
    return (await db.execute(select(func.count(LoRaWANGateway.id)))).scalar_one()


async def test_preview_writes_nothing_then_commit_creates(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, token = await _make_superadmin(db_session)
    subnet = await _make_subnet(db_session)
    ip = await _make_ip(db_session, subnet, "10.0.0.9")
    await db_session.commit()
    body = {
        "csv_text": "\ufeffEUI,IP,Name,Plan,Port\r\n"
        "AA-BB-CC-DD-EE-FF-00-11,10.0.0.9/24,roof,eu 868,1701\r\n"
        "0011223344556677,,spare,,\r\n",
        "column_map": _MAP,
    }

    preview = await client.post(PREVIEW, headers=_auth(token), json=body)
    assert preview.status_code == 200, preview.text
    assert preview.json()["create_count"] == 2
    assert await _count(db_session) == 0

    commit = await client.post(COMMIT, headers=_auth(token), json=body)
    assert commit.status_code == 201, commit.text
    assert commit.json()["created"] == 2

    rows = {g.gateway_eui: g for g in (await db_session.execute(select(LoRaWANGateway))).scalars()}
    roof = rows["aabbccddeeff0011"]
    assert (roof.ip_address_id, roof.subnet_id) == (ip.id, subnet.id)
    assert (roof.channel_plan, roof.port, roof.seen_via) == ("EU868", 1701, "import")
    spare = rows["0011223344556677"]
    assert (spare.ip_address_id, spare.port, spare.channel_plan) == (None, 1700, None)
    audits = (
        await db_session.execute(
            select(func.count(AuditLog.id)).where(
                AuditLog.resource_type == "lorawan_gateway", AuditLog.action == "create"
            )
        )
    ).scalar_one()
    assert audits == 2


async def test_row_errors_are_reported_and_good_rows_land(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, token = await _make_superadmin(db_session)
    await db_session.commit()
    body = {
        "csv_text": "EUI,IP,Name,Plan,Port\n"
        "0000000000000001,,ok,,\n"
        "00:00:00:00:00:00:00:01,,dup,,\n"
        "nothex,,x,,\n"
        "0000000000000002,10.9.9.9,x,,\n"
        "0000000000000003,,x,EU999,\n"
        "0000000000000004,,x,,70000\n"
        "0000000000000005,::zz,x,,\n"
        f"0000000000000006,,{'n' * 256},,\n",
        "column_map": _MAP,
    }
    commit = await client.post(COMMIT, headers=_auth(token), json=body)
    assert commit.status_code == 201, commit.text
    assert (commit.json()["created"], commit.json()["errors"]) == (1, 7)
    assert await _count(db_session) == 1


async def test_overwrite_keeps_unfilled_values(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, token = await _make_superadmin(db_session)
    subnet = await _make_subnet(db_session)
    ip = await _make_ip(db_session, subnet, "10.0.0.9")
    db_session.add(
        LoRaWANGateway(
            gateway_eui="0000000000000001",
            name="old",
            vendor="kept",
            port=1800,
            ip_address_id=ip.id,
            subnet_id=subnet.id,
            custom_fields={"asset": "A1"},
        )
    )
    await db_session.commit()
    body = {
        "csv_text": "EUI,IP,Name,Plan,Port\n0000000000000001,,new,,\n",
        "column_map": _MAP,
    }

    skipped = await client.post(COMMIT, headers=_auth(token), json=body)
    assert skipped.json()["skipped"] == 1

    updated = await client.post(
        COMMIT, headers=_auth(token), json={**body, "overwrite_existing": True}
    )
    assert updated.json()["updated"] == 1, updated.text
    row = (await db_session.execute(select(LoRaWANGateway))).scalar_one()
    await db_session.refresh(row)
    assert (row.name, row.vendor, row.port) == ("new", "kept", 1800)
    assert row.ip_address_id == ip.id
    assert row.custom_fields == {"asset": "A1"}


async def test_address_in_two_spaces_and_trashed_subnet(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, token = await _make_superadmin(db_session)
    first = await _make_subnet(db_session)
    second = await _make_subnet(db_session)
    wanted = await _make_ip(db_session, first, "10.0.0.9")
    await _make_ip(db_session, second, "10.0.0.9")
    await db_session.commit()
    body = {"csv_text": "EUI,IP\n0000000000000001,10.0.0.9\n", "column_map": _MAP}
    body["column_map"] = {"gateway_eui": "EUI", "address": "IP"}

    ambiguous = await client.post(PREVIEW, headers=_auth(token), json=body)
    assert ambiguous.json()["error_count"] == 1
    scoped = await client.post(
        PREVIEW, headers=_auth(token), json={**body, "space_id": str(first.space_id)}
    )
    assert scoped.json()["rows"][0]["ip_address_id"] == str(wanted.id)

    # Once one of the two subnets is in the Trash, the address is unambiguous.
    second.deleted_at = func.now()
    await db_session.commit()
    live = await client.post(PREVIEW, headers=_auth(token), json=body)
    assert live.json()["rows"][0]["ip_address_id"] == str(wanted.id), live.text


@pytest.mark.parametrize(
    "extra",
    [
        {"column_map": {"gateway_eui": "Missing"}},
        {"csv_text": "  \n "},
        {"csv_text": "EUI\n" + "0000000000000001\n" * 2001},
        {"space_id": "00000000-0000-0000-0000-000000000000"},
    ],
    ids=["unknown-column", "blank", "over-cap", "unknown-space"],
)
async def test_unusable_request_is_422(
    client: AsyncClient, db_session: AsyncSession, extra: dict
) -> None:
    _, token = await _make_superadmin(db_session)
    await db_session.commit()
    body = {"csv_text": "EUI\n0000000000000001\n", "column_map": {"gateway_eui": "EUI"}, **extra}
    for url in (PREVIEW, COMMIT):
        resp = await client.post(url, headers=_auth(token), json=body)
        assert resp.status_code == 422, resp.text


async def test_read_permission_cannot_import(client: AsyncClient, db_session: AsyncSession) -> None:
    _, token = await _make_user_with_perm(
        db_session, {"action": "read", "resource_type": "lorawan_gateway"}
    )
    await db_session.commit()
    body = {"csv_text": "EUI\n0000000000000001\n", "column_map": {"gateway_eui": "EUI"}}
    for url in (PREVIEW, COMMIT):
        resp = await client.post(url, headers=_auth(token), json=body)
        assert resp.status_code == 403, resp.text


@pytest.mark.parametrize("q", ["aa:bb:cc", "AA-BB-CC", "aabbcc"])
async def test_search_finds_an_eui_however_it_is_written(
    client: AsyncClient, db_session: AsyncSession, q: str
) -> None:
    _, token = await _make_superadmin(db_session)
    db_session.add(LoRaWANGateway(gateway_eui="aabbccddeeff0011"))
    db_session.add(LoRaWANGateway(gateway_eui="0000000000000001"))
    await db_session.commit()
    resp = await client.get("/api/v1/lorawan/gateways", params={"q": q}, headers=_auth(token))
    assert [g["gateway_eui"] for g in resp.json()["items"]] == ["aabbccddeeff0011"]


@pytest.mark.parametrize(
    "args", [{"gateway_eui": "AA-BB-CC-DD-EE-FF-00-11"}, {"q": "aa:bb:cc"}], ids=["eui", "q"]
)
async def test_copilot_finds_an_eui_written_with_separators(
    db_session: AsyncSession, args: dict[str, str]
) -> None:
    user, _ = await _make_superadmin(db_session)
    db_session.add(LoRaWANGateway(gateway_eui="aabbccddeeff0011"))
    db_session.add(LoRaWANGateway(gateway_eui="0000000000000001"))
    await db_session.commit()
    found = await find_lorawan_gateways(db_session, user, FindLoRaWANGatewaysArgs(**args))
    assert [g["gateway_eui"] for g in found] == ["aabbccddeeff0011"]


async def test_import_resolves_only_addresses_the_caller_may_read(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """A registry-only role must not learn what IPAM holds, or anchor to it."""
    _, token = await _make_user_with_perm(
        db_session, {"action": "admin", "resource_type": "lorawan_gateway"}
    )
    subnet = await _make_subnet(db_session)
    ip = await _make_ip(db_session, subnet, "10.0.0.9")
    ip.hostname = "not-for-you"
    await db_session.commit()
    body = {
        "csv_text": "EUI,IP\n0000000000000001,10.0.0.9\n0000000000000002,10.0.0.10\n",
        "column_map": {"gateway_eui": "EUI", "address": "IP"},
    }

    preview = await client.post(PREVIEW, headers=_auth(token), json=body)
    assert preview.status_code == 200, preview.text
    hidden, absent = preview.json()["rows"]
    assert (hidden["action"], hidden["ip_address_id"]) == ("error", None)
    assert hidden["reason"] == absent["reason"]
    commit = await client.post(COMMIT, headers=_auth(token), json=body)
    assert commit.json()["created"] == 0, commit.text
    assert await _count(db_session) == 0


async def test_import_resolves_within_a_subnet_scoped_read_grant(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    user, token = await _make_user_with_perm(
        db_session, {"action": "admin", "resource_type": "lorawan_gateway"}
    )
    mine = await _make_subnet(db_session)
    other = await _make_subnet(db_session)
    wanted = await _make_ip(db_session, mine, "10.0.0.9")
    await _make_ip(db_session, other, "10.0.0.9")
    await db_session.refresh(user, ["groups"])
    role = user.groups[0].roles[0]
    role.permissions = [
        *role.permissions,
        {"action": "read", "resource_type": "subnet", "resource_id": str(mine.id)},
    ]
    await db_session.commit()
    body = {
        "csv_text": "EUI,IP\n0000000000000001,10.0.0.9\n",
        "column_map": {"gateway_eui": "EUI", "address": "IP"},
    }
    preview = await client.post(PREVIEW, headers=_auth(token), json=body)
    assert preview.json()["rows"][0]["ip_address_id"] == str(wanted.id), preview.text


@pytest.mark.parametrize("overwrite", [False, True], ids=["keep", "overwrite"])
async def test_gateway_registered_while_importing_is_409_not_overwritten(
    client: AsyncClient,
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    overwrite: bool,
) -> None:
    """Someone else registers the EUI after the plan was made."""
    _, token = await _make_superadmin(db_session)
    await db_session.commit()
    lorawan_router = importlib.import_module("app.api.v1.lorawan.router")
    real_plan = lorawan_router.plan_import

    async def plan_then_race(db, parsed, **kwargs):
        plan = await real_plan(db, parsed, **kwargs)
        db_session.add(LoRaWANGateway(gateway_eui="0000000000000002", name="theirs"))
        await db_session.commit()
        return plan

    monkeypatch.setattr(lorawan_router, "plan_import", plan_then_race)
    resp = await client.post(
        COMMIT,
        headers=_auth(token),
        json={
            "csv_text": "EUI,Name\n0000000000000001,a\n0000000000000002,mine\n",
            "column_map": {"gateway_eui": "EUI", "name": "Name"},
            "overwrite_existing": overwrite,
        },
    )
    assert resp.status_code == 409, resp.text
    # The whole import rolled back and their row is as they left it.
    rows = (await db_session.execute(select(LoRaWANGateway.name))).scalars().all()
    assert rows == ["theirs"]


@pytest.mark.parametrize(
    ("typed", "stored"),
    [("AS923", "AS923"), ("AS923-1", "AS923-1"), ("as923_2", "AS923-2"), ("AS 923-4", "AS923-4")],
    ids=["plain", "group1", "group2", "group4"],
)
async def test_as923_groups_are_channel_plans(
    client: AsyncClient, db_session: AsyncSession, typed: str, stored: str
) -> None:
    _, token = await _make_superadmin(db_session)
    await db_session.commit()
    resp = await client.post(
        COMMIT,
        headers=_auth(token),
        json={
            "csv_text": f"EUI;Plan\n0000000000000001;{typed}\n",
            "column_map": {"gateway_eui": "EUI", "channel_plan": "Plan"},
            "delimiter": ";",
        },
    )
    assert resp.json()["created"] == 1, resp.text
    listed = await client.get(
        "/api/v1/lorawan/gateways", params={"channel_plan": stored}, headers=_auth(token)
    )
    assert [g["channel_plan"] for g in listed.json()["items"]] == [stored]


async def test_blank_spreadsheet_rows_do_not_count_toward_the_cap(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, token = await _make_superadmin(db_session)
    await db_session.commit()
    rows = "".join(f"{i:016x}\n" for i in range(2000))
    resp = await client.post(
        PREVIEW,
        headers=_auth(token),
        json={
            "csv_text": "EUI,Name\n" + ",\n" * 3 + rows,
            "column_map": {"gateway_eui": "EUI"},
        },
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["create_count"] == 2000


async def test_tenant_user_cannot_reach_the_import(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    side = await make_side(db_session, "acme")
    side.user.groups[0].roles[0].permissions = [{"action": "admin", "resource_type": "*"}]
    await db_session.commit()
    body = {"csv_text": "EUI\n0000000000000001\n", "column_map": {"gateway_eui": "EUI"}}
    for url in (PREVIEW, COMMIT):
        resp = await client.post(url, headers=side.headers, json=body)
        assert resp.status_code == 403, resp.text
