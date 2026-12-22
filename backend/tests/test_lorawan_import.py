"""LoRaWAN gateway CSV import, EUI search and published DevAddr vectors (#4747)."""

from __future__ import annotations

import pytest
from httpx import AsyncClient
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.audit import AuditLog
from app.models.lorawan import LoRaWANGateway
from app.services.ai.tools.lorawan import FindLoRaWANGatewaysArgs, find_lorawan_gateways
from app.services.lorawan.registry import netid_prefix_range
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
