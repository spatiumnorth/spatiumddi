"""#5162: the custom-field definitions read admits a caller who may read or
write rows of the type, so a subnet-scoped writer's dialogs draw the fields."""

from __future__ import annotations

import uuid

from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.auth import Group, Role, User
from app.models.ipam import CustomFieldDefinition


async def _token(db: AsyncSession, permissions: list[dict]) -> dict[str, str]:
    user = User(
        username=f"u-{uuid.uuid4().hex[:8]}",
        email=f"u-{uuid.uuid4().hex[:8]}@t.io",
        display_name="u",
        hashed_password=hash_password("password123"),
    )
    role = Role(name=f"role-{uuid.uuid4().hex[:8]}", permissions=permissions)
    group = Group(name=f"grp-{uuid.uuid4().hex[:8]}")
    group.roles = [role]
    user.groups = [group]
    db.add_all([role, group, user])
    await db.flush()
    return {"Authorization": f"Bearer {create_access_token(str(user.id))}"}


async def _defs(db: AsyncSession) -> None:
    for rt in ("subnet", "ip_address"):
        db.add(
            CustomFieldDefinition(
                resource_type=rt, name=f"f_{rt}", label=rt, field_type="text", options=None
            )
        )
    await db.flush()


async def test_scoped_subnet_writer_reads_subnet_definitions(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    await _defs(db_session)
    h = await _token(
        db_session,
        [{"action": "write", "resource_type": "subnet", "resource_id": str(uuid.uuid4())}],
    )
    r = await client.get("/api/v1/custom-fields?resource_type=subnet", headers=h)
    assert r.status_code == 200, r.text
    assert [f["name"] for f in r.json()] == ["f_subnet"]
    # Narrowed to the types the caller has rows access to.
    r = await client.get("/api/v1/custom-fields", headers=h)
    assert r.status_code == 200
    assert [f["name"] for f in r.json()] == ["f_subnet"]
    r = await client.get("/api/v1/custom-fields?resource_type=ip_address", headers=h)
    assert r.status_code == 403


async def test_no_ipam_access_still_403(client: AsyncClient, db_session: AsyncSession) -> None:
    await _defs(db_session)
    h = await _token(db_session, [{"action": "read", "resource_type": "dns_zone"}])
    r = await client.get("/api/v1/custom-fields?resource_type=subnet", headers=h)
    assert r.status_code == 403
    assert (await client.get("/api/v1/custom-fields", headers=h)).status_code == 403


async def test_subnet_writer_cannot_write_definitions(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _token(db_session, [{"action": "write", "resource_type": "subnet"}])
    r = await client.post(
        "/api/v1/custom-fields",
        headers=h,
        json={"resource_type": "subnet", "name": "x", "label": "X", "field_type": "text"},
    )
    assert r.status_code == 403
