"""#6060: an address whose subnet is in the Trash is not a target for a new link.

``IPAddress`` is not soft-deleted with its subnet, so the DICOM and OT
importers (and an E911 ``ip`` binding) could still anchor to one.
"""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dicom import DICOMApplicationEntity
from app.models.e911 import ERLBinding
from app.models.ipam import IPAddress, Subnet
from app.models.ot import OTDevice
from tests.test_dicom import _auth, _make_ip, _make_subnet, _make_superadmin
from tests.test_e911_delete_guard_3891 import _erl

ADDR = "10.60.0.9"
_NO_MATCH = "no IPAM address matches"

_DICOM = (
    "/api/v1/dicom/aes/import",
    {"csv_text": f"AE,IP\nPACS,{ADDR}\n", "column_map": {"ae_title": "AE", "address": "IP"}},
    DICOMApplicationEntity,
)
_OT = (
    "/api/v1/ot/devices/import",
    {
        "csv_text": f"IP,Name\n{ADDR},plc-1\n",
        "column_map": {"address": "IP", "profinet_device_name": "Name"},
        "default_ot_protocol": "modbus_tcp",
    },
    OTDevice,
)
_IMPORTS = pytest.mark.parametrize("url,body,model", [_DICOM, _OT], ids=["dicom", "ot"])


async def _setup(db: AsyncSession) -> tuple[dict[str, str], Subnet, IPAddress]:
    _, token = await _make_superadmin(db)
    subnet = await _make_subnet(db, "10.60.0.0/24")
    ip = await _make_ip(db, subnet, ADDR)
    await db.commit()
    return _auth(token), subnet, ip


async def _trash(client: AsyncClient, headers: dict[str, str], subnet_id: uuid.UUID) -> None:
    r = await client.delete(f"/api/v1/ipam/subnets/{subnet_id}?force=true", headers=headers)
    assert r.status_code == 204, r.text


async def _restore(client: AsyncClient, headers: dict[str, str], subnet_id: uuid.UUID) -> None:
    r = await client.post(f"/api/v1/admin/trash/subnet/{subnet_id}/restore", headers=headers)
    assert r.status_code == 200, r.text


async def _run(
    client: AsyncClient, headers: dict[str, str], url: str, step: str, body: dict[str, Any]
) -> dict[str, Any]:
    r = await client.post(f"{url}/{step}", headers=headers, json=body)
    assert r.status_code == (201 if step == "commit" else 200), r.text
    return r.json()["rows"][0]


async def _count(db: AsyncSession, model: type) -> int:
    return int(await db.scalar(select(func.count()).select_from(model)) or 0)


@_IMPORTS
@pytest.mark.parametrize("scoped", [False, True], ids=["any-space", "space_id"])
async def test_import_skips_trashed_subnet_until_restored(
    client: AsyncClient,
    db_session: AsyncSession,
    url: str,
    body: dict[str, Any],
    model: type,
    scoped: bool,
) -> None:
    headers, subnet, ip = await _setup(db_session)
    subnet_id, ip_id = subnet.id, ip.id
    if scoped:
        body = {**body, "space_id": str(subnet.space_id)}
    await _trash(client, headers, subnet_id)

    for step in ("preview", "commit"):
        row = await _run(client, headers, url, step, body)
        assert row["action"] == "error", row
        assert _NO_MATCH in row["reason"]
        assert row["ip_address_id"] is None
    assert await _count(db_session, model) == 0

    await _restore(client, headers, subnet_id)
    for step in ("preview", "commit"):
        row = await _run(client, headers, url, step, body)
        assert (row["action"], row["ip_address_id"]) == ("create", str(ip_id))
    assert await _count(db_session, model) == 1


@_IMPORTS
async def test_import_prefers_the_live_address_over_a_trashed_one(
    client: AsyncClient,
    db_session: AsyncSession,
    url: str,
    body: dict[str, Any],
    model: type,
) -> None:
    headers, subnet, _ = await _setup(db_session)
    live = await _make_ip(db_session, await _make_subnet(db_session, "10.60.0.0/24"), ADDR)
    live_id = live.id
    await db_session.commit()
    await _trash(client, headers, subnet.id)

    for step in ("preview", "commit"):
        row = await _run(client, headers, url, step, body)
        assert (row["action"], row["ip_address_id"]) == ("create", str(live_id)), row


@_IMPORTS
async def test_overwrite_leaves_a_row_anchored_in_the_trash_alone(
    client: AsyncClient,
    db_session: AsyncSession,
    url: str,
    body: dict[str, Any],
    model: Any,
) -> None:
    headers, subnet, ip = await _setup(db_session)
    subnet_id, ip_id = subnet.id, ip.id
    assert (await _run(client, headers, url, "commit", body))["action"] == "create"
    await _trash(client, headers, subnet_id)

    body = {**body, "overwrite_existing": True}
    for step in ("preview", "commit"):
        row = await _run(client, headers, url, step, body)
        assert row["action"] == "error", row
    anchors = (await db_session.execute(select(model.ip_address_id))).scalars().all()
    assert anchors == [ip_id]


async def test_e911_binding_refuses_an_address_in_the_trash(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, subnet, ip = await _setup(db_session)
    erl = await _erl(db_session)
    await db_session.commit()
    subnet_id = subnet.id
    body = {"erl_id": str(erl.id), "rule_kind": "ip", "ip_address_id": str(ip.id)}
    await _trash(client, headers, subnet_id)

    r = await client.post("/api/v1/e911/bindings", headers=headers, json=body)
    assert r.status_code == 422, r.text
    assert await _count(db_session, ERLBinding) == 0

    await _restore(client, headers, subnet_id)
    r = await client.post("/api/v1/e911/bindings", headers=headers, json=body)
    assert r.status_code == 201, r.text
