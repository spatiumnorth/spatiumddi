"""A Windows DHCP server is written to, so the API must not say otherwise (#6201)."""

from __future__ import annotations

import uuid

from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.main import app
from app.models.auth import User
from app.models.dhcp import DHCPServer


async def test_config_push_refusal_and_flag_do_not_say_read_only(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    user = User(
        username=f"u-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.com",
        display_name="admin",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    server = DHCPServer(name="win-6201", driver="windows_dhcp", host="192.0.2.10")
    db_session.add_all([user, server])
    await db_session.commit()
    headers = {"Authorization": f"Bearer {create_access_token(str(user.id))}"}

    got = await client.get(f"/api/v1/dhcp/servers/{server.id}", headers=headers)
    assert got.status_code == 200, got.text
    assert got.json()["is_read_only"] is True  # unchanged for existing clients

    res = await client.post(f"/api/v1/dhcp/servers/{server.id}/sync", headers=headers)
    assert res.status_code == 400, res.text
    assert "read-only" not in res.json()["detail"]
    assert "written to the server" in res.json()["detail"]

    field = next(
        s["properties"]["is_read_only"]
        for name, s in app.openapi()["components"]["schemas"].items()
        if name.endswith("ServerResponse") and "is_read_only" in s.get("properties", {})
    )
    assert "writes to the server" in field["description"]
