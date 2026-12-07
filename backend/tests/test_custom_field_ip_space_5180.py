"""#5180 — an IP space keeps no custom fields, so a definition for one is refused."""

from __future__ import annotations

import uuid

from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.auth import User
from app.models.ipam import CustomFieldDefinition


async def _headers(db: AsyncSession) -> dict[str, str]:
    user = User(
        username=f"u-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.test",
        display_name="admin",
        hashed_password=hash_password("password123"),
        is_superadmin=True,
    )
    db.add(user)
    await db.commit()
    return {"Authorization": f"Bearer {create_access_token(str(user.id))}"}


def _body(resource_type: str) -> dict:
    return {
        "resource_type": resource_type,
        "name": "cost_centre",
        "label": "Cost centre",
        "field_type": "text",
    }


async def test_ip_space_definition_refused(client: AsyncClient, db_session: AsyncSession) -> None:
    h = await _headers(db_session)
    r = await client.post("/api/v1/custom-fields", headers=h, json=_body("ip_space"))
    assert r.status_code == 422, r.text
    assert "no custom fields" in r.text
    listed = await client.get("/api/v1/custom-fields?resource_type=ip_space", headers=h)
    assert all(f["resource_type"] != "ip_space" for f in listed.json())


async def test_other_types_still_accepted(client: AsyncClient, db_session: AsyncSession) -> None:
    h = await _headers(db_session)
    for rt in ("ip_block", "subnet", "ip_address"):
        r = await client.post("/api/v1/custom-fields", headers=h, json=_body(rt))
        assert r.status_code == 201, r.text


async def test_existing_ip_space_definition_stays_deletable(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _headers(db_session)
    row = CustomFieldDefinition(
        resource_type="ip_space", name="legacy", label="Legacy", field_type="text"
    )
    db_session.add(row)
    await db_session.commit()
    got = await client.get("/api/v1/custom-fields", headers=h)
    assert any(f["name"] == "legacy" for f in got.json())
    r = await client.delete(f"/api/v1/custom-fields/{row.id}", headers=h)
    assert r.status_code in (200, 204), r.text


async def test_update_cannot_move_a_definition_to_ip_space(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _headers(db_session)
    r = await client.post("/api/v1/custom-fields", headers=h, json=_body("subnet"))
    assert r.status_code == 201, r.text
    fid = r.json()["id"]
    r = await client.put(
        f"/api/v1/custom-fields/{fid}", headers=h, json={"resource_type": "ip_space"}
    )
    assert r.status_code < 500, r.text
    got = await client.get(f"/api/v1/custom-fields/{fid}", headers=h)
    assert got.json()["resource_type"] == "subnet"
