"""The Viewer's description says what a read wildcard does not reach (#6801).

It read "Read-only access to every resource." while the lists below take a
superadmin whatever the role grants. The gates stay as they are; the prose is
held to them here.
"""

from __future__ import annotations

import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.main import _BUILTIN_ROLES, _seed_builtin_roles
from app.models.auth import Group, Role, User

# Lists the description names, each with the words that name it.
REFUSED = [
    ("/api/v1/users", "users"),
    ("/api/v1/auth-providers", "sign-in providers"),
    ("/api/v1/webhooks", "webhooks"),
    ("/api/v1/admin/trash", "the Trash"),
    ("/api/v1/backup/targets", "backups"),
    ("/api/v1/tenants", "tenants"),
    ("/api/v1/ai/providers", "AI providers"),
    ("/api/v1/admin/postgres/overview", "Platform Insights"),
    ("/api/v1/diagnostics/errors", "diagnostics"),
    ("/api/v1/migration/cutover/plans", "Windows cutover"),
    ("/api/v1/dns/import/windows-dns/servers", "DNS and DHCP importers"),
    ("/api/v1/dhcp/import/windows/servers", "DNS and DHCP importers"),
]


async def _viewer(db: AsyncSession) -> dict[str, str]:
    tag = uuid.uuid4().hex[:8]
    _, perms = _BUILTIN_ROLES["Viewer"]
    role = Role(name=f"r-{tag}", description="", permissions=perms)
    user = User(
        username=f"u-{tag}",
        email=f"{tag}@example.test",
        display_name="U",
        hashed_password=hash_password("x"),
    )
    group = Group(name=f"g-{tag}", description="")
    group.roles = [role]
    group.users = [user]
    db.add_all([role, user, group])
    await db.flush()
    return {"Authorization": f"Bearer {create_access_token(str(user.id))}"}


@pytest.mark.asyncio
async def test_description_names_what_a_viewer_is_refused(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    desc = " ".join(_BUILTIN_ROLES["Viewer"][0].split())
    assert desc != "Read-only access to every resource."
    assert "superadmin" in desc
    headers = await _viewer(db_session)
    for path, words in REFUSED:
        resp = await client.get(path, headers=headers)
        assert resp.status_code == 403, f"{path}: {resp.status_code} {resp.text}"
        assert words in desc, f"{path} is refused and the description does not say {words!r}"


@pytest.mark.asyncio
async def test_existing_install_gets_the_new_description(db_session: AsyncSession) -> None:
    """Built-in roles cannot be edited, and every start rewrites their text."""
    db_session.add(
        Role(
            name="Viewer",
            description="Read-only access to every resource.",
            is_builtin=True,
            permissions=[{"action": "read", "resource_type": "*"}],
        )
    )
    await db_session.commit()

    await _seed_builtin_roles()

    db_session.expire_all()
    stored = await db_session.scalar(select(Role).where(Role.name == "Viewer"))
    assert stored is not None
    assert stored.description == _BUILTIN_ROLES["Viewer"][0]
