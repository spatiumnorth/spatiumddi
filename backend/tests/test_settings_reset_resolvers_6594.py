"""#6594 — the settings defaults hold the Reverse DNS resolvers.

The column's default is NULL, so the field was missing from the answer and
"Reset to defaults" left the resolvers where they were.
"""

from __future__ import annotations

import uuid

from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.auth import User


async def test_the_defaults_empty_the_resolvers_and_the_save_keeps_it(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    user = User(
        username=f"sa-{uuid.uuid4().hex[:6]}",
        email=f"{uuid.uuid4().hex[:6]}@example.test",
        display_name="superadmin",
        hashed_password=hash_password("password123"),
        auth_source="local",
        is_superadmin=True,
    )
    user.groups = []
    db_session.add(user)
    await db_session.commit()
    headers = {"Authorization": f"Bearer {create_access_token(str(user.id))}"}

    put = await client.put(
        "/api/v1/settings", headers=headers, json={"reverse_dns_resolvers": ["192.0.2.53"]}
    )
    assert put.status_code == 200, put.text

    defaults = (await client.get("/api/v1/settings/defaults", headers=headers)).json()
    assert defaults["reverse_dns_resolvers"] == []

    reset = await client.put(
        "/api/v1/settings",
        headers=headers,
        json={"reverse_dns_resolvers": defaults["reverse_dns_resolvers"]},
    )
    assert reset.status_code == 200, reset.text
    assert reset.json()["reverse_dns_resolvers"] == []
