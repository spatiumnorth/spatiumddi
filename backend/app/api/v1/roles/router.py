"""Roles admin API — CRUD + clone.

Built-in roles (`is_builtin=True`) cannot be deleted and their permissions
are overwritten on every boot to follow the shipped defaults. Admins who
need to tweak a built-in role should clone it first.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable
from typing import Any

import structlog
from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, field_validator
from sqlalchemy import select

from app.api.deps import DB, CurrentUser
from app.api.stepup import require_stepup_if_granting_superadmin
from app.core.line_text import is_storable
from app.core.permissions import (
    caller_can_grant,
    is_any_instance,
    refuse_and_audit,
    require_permission,
)
from app.models.audit import AuditLog
from app.models.auth import Group, Role, User, group_role
from app.services.superadmin_grant import (
    SuperadminModel,
    leaves_no_active_superadmin,
    permissions_grant_superadmin,
)

logger = structlog.get_logger(__name__)
router = APIRouter()


# ``approve`` is the second-person decision on the synthetic ``change_request``
# resource (#62); the builtin Change Approver role holds it, so a clone of that
# role must be saveable (#1631). tests/test_role_actions_1631.py pins this set
# against every action the builtin roles and the permission checks use.
_VALID_ACTIONS = {"read", "write", "delete", "admin", "approve", "*"}


# ── Schemas ───────────────────────────────────────────────────────────────────


class PermissionEntry(BaseModel):
    action: str
    resource_type: str
    resource_id: str | None = None

    @field_validator("action")
    @classmethod
    def _valid_action(cls, v: str) -> str:
        v = v.strip()
        if v not in _VALID_ACTIONS:
            raise ValueError(
                f"action must be one of {sorted(_VALID_ACTIONS)}; see docs/PERMISSIONS.md"
            )
        return v

    @field_validator("resource_type")
    @classmethod
    def _nonempty(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("resource_type cannot be empty; use '*' for wildcard")
        return v


class RoleResponse(BaseModel):
    id: uuid.UUID
    name: str
    description: str
    is_builtin: bool
    permissions: list[dict[str, Any]]


class RoleCreate(BaseModel):
    name: str
    description: str = ""
    permissions: list[PermissionEntry] = []

    @field_validator("name")
    @classmethod
    def _nonempty(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("Role name cannot be empty")
        return v


class RoleUpdate(BaseModel):
    name: str | None = None
    description: str | None = None
    permissions: list[PermissionEntry] | None = None
    # #1412 — the caller's step-up, needed only when the edit adds ``*`` /
    # ``*`` to a role that groups with members already hold.
    stepup_password: str | None = None
    stepup_totp_code: str | None = None

    @field_validator("name")
    @classmethod
    def _nonempty(cls, v: str | None) -> str | None:
        if v is None:
            return v
        v = v.strip()
        if not v:
            raise ValueError("Role name cannot be empty")
        return v


class RoleClone(BaseModel):
    name: str

    @field_validator("name")
    @classmethod
    def _nonempty(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("Clone name cannot be empty")
        return v


# ── Helpers ───────────────────────────────────────────────────────────────────


def _to_response(r: Role) -> RoleResponse:
    return RoleResponse(
        id=r.id,
        name=r.name,
        description=r.description,
        is_builtin=r.is_builtin,
        permissions=list(r.permissions or []),
    )


def _perm_list_to_dicts(perms: list[PermissionEntry]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for p in perms:
        entry: dict[str, Any] = {
            "action": p.action,
            "resource_type": p.resource_type,
        }
        # "Any instance" is stored as no id, whichever way it was written.
        if not is_any_instance(p.resource_id):
            entry["resource_id"] = p.resource_id
        out.append(entry)
    return out


async def _enforce_grant_ceiling(
    db: DB,
    actor: User,
    request: Request,
    perms: list[Any],
    *,
    action: str,
    resource_id: str,
    resource_display: str,
    detail: str = (
        "You can only grant permissions you already hold, and only a "
        "superadmin can grant wildcard ('*') permissions."
    ),
) -> None:
    """SECURITY (#400, finding C4): privilege ceiling on role authoring.

    A non-superadmin holding delegated ``admin:role`` could otherwise mint a
    ``{action:"*", resource_type:"*"}`` role (or any permission they don't hold)
    and self-assign it → effective superadmin. ``caller_can_grant`` rejects
    wildcard minting and any triple the caller doesn't already hold. Effective
    superadmins bypass so the platform owner can still build arbitrary roles.

    The same ceiling bounds changing or deleting an existing role: whoever
    could not have created its current permissions cannot take them away
    from the groups that hold it either. A refusal writes a ``denied`` audit
    row, as a ``require_permission`` refusal does.
    """
    if caller_can_grant(actor, perms):
        return
    await refuse_and_audit(
        db,
        actor,
        request,
        action=action,
        resource_type="role",
        resource_id=resource_id,
        resource_display=resource_display,
        reason="above the caller's privilege ceiling",
        detail=detail,
    )


async def _enforce_superadmin_remains(
    db: DB,
    actor: User,
    request: Request,
    change: Callable[[SuperadminModel], None],
    *,
    action: str,
    role: Role,
) -> None:
    """Refuse (409) a role change that would leave no active superadmin."""
    if not await leaves_no_active_superadmin(db, change):
        return
    await refuse_and_audit(
        db,
        actor,
        request,
        action=action,
        resource_type="role",
        resource_id=str(role.id),
        resource_display=f"{action} role {role.name}",
        reason="would leave no active superadmin",
        status_code=status.HTTP_409_CONFLICT,
        detail=(
            "This change would leave no active superadmin. Make another account a "
            "superadmin first."
        ),
    )


def _audit(
    actor: User,
    action: str,
    role: Role,
    summary: str,
    stepup_method: str | None = None,
    granted: int = 0,
) -> AuditLog:
    return AuditLog(
        user_id=actor.id,
        user_display_name=actor.display_name,
        auth_source=actor.auth_source,
        action=action,
        resource_type="role",
        resource_id=str(role.id),
        resource_display=summary,
        # #1412 — an edit that needed the step-up records how many users it
        # made superadmins (none yet for a group only a directory fills), and
        # the step-up that allowed it.
        new_value=(
            {"granted_superadmin": granted, "stepup_method": stepup_method}
            if stepup_method
            else None
        ),
    )


# ── Routes ────────────────────────────────────────────────────────────────────


@router.get(
    "",
    response_model=list[RoleResponse],
    dependencies=[Depends(require_permission("read", "role"))],
)
async def list_roles(db: DB, _: CurrentUser) -> list[RoleResponse]:
    """List roles; needs `read` on `role` (the Groups admin page uses this
    to populate the role picker). Mutations require admin on `role`."""
    res = await db.execute(select(Role).order_by(Role.is_builtin.desc(), Role.name))
    return [_to_response(r) for r in res.scalars().all()]


@router.post(
    "",
    response_model=RoleResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(require_permission("admin", "role"))],
)
async def create_role(
    body: RoleCreate, request: Request, current_user: CurrentUser, db: DB
) -> RoleResponse:
    # A name the database cannot hold has no duplicate to find; the refusal below
    # still writes its row (#7469).
    if is_storable(body.name) and await db.scalar(select(Role).where(Role.name == body.name)):
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Role name already in use")
    await _enforce_grant_ceiling(
        db,
        current_user,
        request,
        list(body.permissions),
        action="create",
        resource_id=body.name,
        resource_display=f"create role {body.name}",
    )
    r = Role(
        name=body.name,
        description=body.description,
        is_builtin=False,
        permissions=_perm_list_to_dicts(body.permissions),
    )
    db.add(r)
    await db.flush()
    db.add(_audit(current_user, "create", r, f"Created role {r.name}"))
    await db.commit()
    await db.refresh(r)
    logger.info("role_created", name=r.name, by=current_user.username)
    return _to_response(r)


@router.get(
    "/{role_id}",
    response_model=RoleResponse,
    dependencies=[Depends(require_permission("read", "role"))],
)
async def get_role(role_id: uuid.UUID, db: DB, _: CurrentUser) -> RoleResponse:
    r = await db.get(Role, role_id)
    if r is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Role not found")
    return _to_response(r)


@router.put(
    "/{role_id}",
    response_model=RoleResponse,
    dependencies=[Depends(require_permission("admin", "role"))],
)
async def update_role(
    role_id: uuid.UUID,
    body: RoleUpdate,
    request: Request,
    current_user: CurrentUser,
    db: DB,
) -> RoleResponse:
    r = await db.get(Role, role_id)
    if r is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Role not found")
    if r.is_builtin:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Built-in roles cannot be edited directly. Clone this role first.",
        )
    if body.name is not None and body.name != r.name and is_storable(body.name):
        dup = await db.scalar(select(Role).where(Role.name == body.name, Role.id != r.id))
        if dup is not None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT, detail="Role name already in use"
            )
    new_permissions = None
    method: str | None = None
    granted = 0
    if body.permissions is not None:
        # Both what the role carries now (whoever could not have granted it
        # cannot take it away from the groups holding it) and what it will.
        await _enforce_grant_ceiling(
            db,
            current_user,
            request,
            [*(r.permissions or []), *body.permissions],
            action="update",
            resource_id=str(r.id),
            resource_display=f"update role {r.name}",
        )
        new_permissions = _perm_list_to_dicts(body.permissions)
        role_id = r.id
        wildcard = permissions_grant_superadmin(new_permissions)
        # A group bound to a tenant never carries a * / * role (#4263): that
        # makes every member an effective superadmin, whom no tenant confines.
        # The group routes refuse attaching one; this refuses growing one.
        any_wildcard = any(
            p.get("action") == "*" and p.get("resource_type") == "*" for p in new_permissions
        )
        if any_wildcard and await db.scalar(
            select(Group.id)
            .join(group_role, group_role.c.group_id == Group.id)
            .where(group_role.c.role_id == r.id, Group.tenant_id.is_not(None))
            .limit(1)
        ):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="A group bound to a tenant cannot carry a superadmin (* / *) role",
            )

        def _change(model: SuperadminModel) -> None:
            model.role_wildcard[role_id] = wildcard

        await _enforce_superadmin_remains(
            db, current_user, request, _change, action="update", role=r
        )

        # Before touching the row: a refused step-up commits its audit row.
        method, granted = await require_stepup_if_granting_superadmin(
            db,
            current_user,
            password=body.stepup_password,
            totp_code=body.stepup_totp_code,
            change=_change,
            action="update",
            resource_type="role",
            resource_id=str(r.id),
            resource_display=f"update role {r.name}",
        )
    unchanged = (
        (body.name is None or body.name == r.name)
        and (body.description is None or body.description == r.description)
        and (new_permissions is None or new_permissions == r.permissions)
    )
    if body.name is not None:
        r.name = body.name
    if body.description is not None:
        r.description = body.description
    if new_permissions is not None:
        r.permissions = new_permissions
    # An edit that changes nothing writes no audit row (#4452); a step-up
    # that was verified is still recorded.
    if not unchanged or method is not None:
        db.add(_audit(current_user, "update", r, f"Updated role {r.name}", method, granted))
    await db.commit()
    await db.refresh(r)
    return _to_response(r)


@router.delete(
    "/{role_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    dependencies=[Depends(require_permission("admin", "role"))],
)
async def delete_role(
    role_id: uuid.UUID, request: Request, current_user: CurrentUser, db: DB
) -> None:
    r = await db.get(Role, role_id)
    if r is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Role not found")
    if r.is_builtin:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Built-in roles cannot be deleted. Clone and delete the clone instead.",
        )
    await _enforce_grant_ceiling(
        db,
        current_user,
        request,
        list(r.permissions or []),
        action="delete",
        resource_id=str(r.id),
        resource_display=f"delete role {r.name}",
        detail=(
            "You can only delete a role whose permissions you already hold, and "
            "only a superadmin can delete a role carrying wildcard ('*') permissions."
        ),
    )
    doomed = r.id

    def _change(model: SuperadminModel) -> None:
        model.role_wildcard.pop(doomed, None)
        for roles in model.group_roles.values():
            roles.discard(doomed)

    await _enforce_superadmin_remains(db, current_user, request, _change, action="delete", role=r)
    name = r.name
    db.add(_audit(current_user, "delete", r, f"Deleted role {name}"))
    await db.delete(r)
    await db.commit()
    logger.info("role_deleted", name=name, by=current_user.username)


@router.post(
    "/{role_id}/clone",
    response_model=RoleResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(require_permission("admin", "role"))],
)
async def clone_role(
    role_id: uuid.UUID,
    body: RoleClone,
    request: Request,
    current_user: CurrentUser,
    db: DB,
) -> RoleResponse:
    src = await db.get(Role, role_id)
    if src is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Role not found")
    # A name the database cannot hold has no duplicate to find; the refusal below
    # still writes its row (#7469).
    if is_storable(body.name) and await db.scalar(select(Role).where(Role.name == body.name)):
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Role name already in use")
    # SECURITY (#400, C4): cloning copies the source permissions verbatim into a
    # role the caller controls — apply the same ceiling so a non-superadmin can't
    # clone a Superadmin (or any over-privileged) role and self-assign the clone.
    await _enforce_grant_ceiling(
        db,
        current_user,
        request,
        list(src.permissions or []),
        action="create",
        resource_id=str(src.id),
        resource_display=f"clone role {src.name}",
        detail=(
            "You can only clone a role whose permissions you already hold, and "
            "only a superadmin can clone a role carrying wildcard ('*') permissions."
        ),
    )
    clone = Role(
        name=body.name,
        description=f"Cloned from '{src.name}'",
        is_builtin=False,
        permissions=list(src.permissions or []),
    )
    db.add(clone)
    await db.flush()
    db.add(_audit(current_user, "create", clone, f"Cloned role {src.name} → {clone.name}"))
    await db.commit()
    await db.refresh(clone)
    return _to_response(clone)
