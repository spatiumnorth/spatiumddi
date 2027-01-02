"""Users with exactly the permissions a test names, for the per-row read tests."""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.main import _BUILTIN_ROLES
from app.models.auth import Group, Role, User
from app.models.feature_module import FeatureModule
from app.services import feature_modules


async def make_user(
    db: AsyncSession, *permissions: dict[str, Any], superadmin: bool = False
) -> tuple[User, dict[str, str]]:
    """A user holding ``permissions`` alone, and its bearer headers."""
    tag = uuid.uuid4().hex[:8]
    user = User(
        username=f"rows-{tag}",
        email=f"rows-{tag}@example.test",
        display_name="rows",
        hashed_password=hash_password("password123"),
        is_superadmin=superadmin,
    )
    user.groups = []
    if permissions:
        role = Role(name=f"role-{tag}", permissions=list(permissions))
        group = Group(name=f"grp-{tag}")
        group.roles = [role]
        user.groups = [group]
        db.add_all([role, group])
    db.add(user)
    await db.commit()
    return user, {"Authorization": f"Bearer {create_access_token(str(user.id))}"}


def builtin(name: str) -> list[dict[str, Any]]:
    return list(_BUILTIN_ROLES[name][1])


def read(resource_type: str, resource_id: object = None) -> dict[str, Any]:
    return grant("read", resource_type, resource_id)


def grant(action: str, resource_type: str, resource_id: object = None) -> dict[str, Any]:
    entry: dict[str, Any] = {"action": action, "resource_type": resource_type}
    if resource_id is not None:
        entry["resource_id"] = str(resource_id)
    return entry


async def set_modules(db: AsyncSession, **states: bool) -> None:
    """Switch feature modules; ``integrations__paloalto`` names
    ``integrations.paloalto``."""
    for key, enabled in states.items():
        module_id = key.replace("__", ".")
        row = await db.get(FeatureModule, module_id)
        if row is None:
            db.add(FeatureModule(id=module_id, enabled=enabled))
        else:
            row.enabled = enabled
    await db.commit()
    feature_modules.invalidate_cache()
