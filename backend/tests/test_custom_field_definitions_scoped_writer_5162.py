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
    # A subnet writer also writes the subnet's addresses (Allocate IP, Edit
    # Address), so the address definitions are answered too.
    r = await client.get("/api/v1/custom-fields?resource_type=ip_address", headers=h)
    assert r.status_code == 200, r.text
    assert [f["name"] for f in r.json()] == ["f_ip_address"]
    # Never a type it has no access to.
    r = await client.get("/api/v1/custom-fields?resource_type=ip_block", headers=h)
    assert r.status_code == 403
    r = await client.get("/api/v1/custom-fields?resource_type=dns_zone", headers=h)
    assert r.status_code == 403


async def test_subnet_reader_list_narrowed_to_its_types(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    await _defs(db_session)
    h = await _token(
        db_session,
        [{"action": "read", "resource_type": "subnet", "resource_id": str(uuid.uuid4())}],
    )
    # No filter: only the types it holds a grant on, not every definition.
    r = await client.get("/api/v1/custom-fields", headers=h)
    assert r.status_code == 200, r.text
    assert [f["name"] for f in r.json()] == ["f_subnet"]
    # Reading a subnet is not writing its addresses.
    r = await client.get("/api/v1/custom-fields?resource_type=ip_address", headers=h)
    assert r.status_code == 403


async def test_address_set_delegate_reads_address_definitions(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """An address-set delegate writes addresses (#103) with no ip_address grant."""
    await _defs(db_session)
    h = await _token(
        db_session,
        [{"action": "write", "resource_type": "address_set", "resource_id": str(uuid.uuid4())}],
    )
    r = await client.get("/api/v1/custom-fields?resource_type=ip_address", headers=h)
    assert r.status_code == 200, r.text
    assert [f["name"] for f in r.json()] == ["f_ip_address"]
    r = await client.get("/api/v1/custom-fields?resource_type=subnet", headers=h)
    assert r.status_code == 403


def test_resource_scoped_token_must_cover_the_type() -> None:
    """A resource-scoped API token narrows its owner here as on other gates."""
    from app.api.v1.custom_fields.router import _definition_read_types

    role = Role(name="r", permissions=[{"action": "read", "resource_type": "subnet"}])
    group = Group(name="g")
    group.roles = [role]
    user = User(username="t", email="t@t.io", display_name="t", hashed_password="x")
    user.is_active = True
    user.is_superadmin = False
    user.groups = [group]
    assert _definition_read_types(user, "subnet") == ["subnet"]
    user._api_token_resource_grants = [  # type: ignore[attr-defined]
        {"action": "read", "resource_type": "dns_zone", "resource_id": None}
    ]
    assert _definition_read_types(user, "subnet") == []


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


async def test_single_definition_keeps_custom_field_read(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    field = CustomFieldDefinition(
        resource_type="subnet", name="one", label="One", field_type="text", options=None
    )
    db_session.add(field)
    await db_session.flush()
    h = await _token(db_session, [{"action": "write", "resource_type": "subnet"}])
    r = await client.get(f"/api/v1/custom-fields/{field.id}", headers=h)
    assert r.status_code == 403
