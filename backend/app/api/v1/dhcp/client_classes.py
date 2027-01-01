"""DHCP client class CRUD — group-centric."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, computed_field
from sqlalchemy import select

from app.api.deps import DB, CurrentUser
from app.api.v1.dhcp._audit import write_audit
from app.api.v1.dhcp.scopes import validate_dhcp_options
from app.core.agent_wake import collect_wake, dhcp_group_channel
from app.core.permissions import require_resource_permission
from app.core.update_nulls import changed_keys, snapshot
from app.models.dhcp import DHCPClientClass, DHCPPool, DHCPScope, DHCPServerGroup
from app.services.dhcp.class_refs import (
    classes_testing_membership,
    describe_pools,
    policies_testing_membership,
    pools_restricted_to,
    reserved_name_reason,
    trash_hint,
)
from app.services.dhcp.kea_limits import (
    member_problem,
    member_refs,
    test_structure_problem,
)
from app.services.dhcp.option_validation import normalize_options, validate_class_test

# Which Kea daemons the class renders into (#1229). ``dual`` sends each option
# to whichever family it is valid in (#1295).
ClassFamily = Literal["ipv4", "ipv6", "dual"]

router = APIRouter(
    tags=["dhcp"], dependencies=[Depends(require_resource_permission("dhcp_client_class"))]
)


class ClientClassCreate(BaseModel):
    name: str
    match_expression: str = ""
    description: str = ""
    address_family: ClassFamily = "ipv4"
    options: dict[str, Any] = {}


class ClientClassUpdate(BaseModel):
    name: str | None = None
    match_expression: str | None = None
    description: str | None = None
    address_family: ClassFamily | None = None
    options: dict[str, Any] | None = None


class ClientClassResponse(BaseModel):
    id: uuid.UUID
    group_id: uuid.UUID
    name: str
    match_expression: str
    description: str
    address_family: ClassFamily
    options: dict[str, Any]
    created_at: datetime
    modified_at: datetime

    model_config = {"from_attributes": True}

    @computed_field  # type: ignore[prop-decorator]
    @property
    def reserved_name(self) -> bool:
        """True for a row stored before #2296 whose name is now reserved.

        Such a row keeps rendering (refusing to would break an existing
        install's bundle); it is flagged so the operator can rename it.
        """
        return reserved_name_reason(self.name) is not None


def _check_name(name: str) -> None:
    if not name.strip():
        raise HTTPException(
            status_code=422, detail="Client class name is required: Kea refuses an unnamed class"
        )
    reason = reserved_name_reason(name)
    if reason is not None:
        raise HTTPException(status_code=422, detail=f"Client class name is reserved: {reason}")


def _check_test(expression: str, family: str) -> None:
    try:
        validate_class_test(expression, family)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


def _check_test_structure(expression: str) -> None:
    if problem := test_structure_problem(expression):
        raise HTTPException(status_code=422, detail=problem)


async def _check_members(
    db: DB,
    group_id: uuid.UUID,
    name: str,
    expression: str,
    family: str,
    *,
    exclude_id: uuid.UUID | None = None,
) -> None:
    """#6544 — every class the test names must be one Kea can define before it."""
    if not member_refs(expression):
        return
    rows = (
        await db.execute(
            select(
                DHCPClientClass.id,
                DHCPClientClass.name,
                DHCPClientClass.match_expression,
                DHCPClientClass.address_family,
            ).where(DHCPClientClass.group_id == group_id)
        )
    ).all()
    others = {r.name: (r.match_expression, r.address_family) for r in rows if r.id != exclude_id}
    if problem := member_problem(name, expression, family, others):
        raise HTTPException(status_code=422, detail=problem)


async def _refuse_orphaned_tests(db: DB, cc: DHCPClientClass, family: str) -> None:
    """Refuse a family change that would leave another class's ``member()``
    naming a class its daemon no longer defines (#6544)."""
    dropped = class_families(cc.address_family) - class_families(family)
    if not dropped:
        return
    rows = (
        await db.execute(
            select(
                DHCPClientClass.name,
                DHCPClientClass.match_expression,
                DHCPClientClass.address_family,
            ).where(DHCPClientClass.group_id == cc.group_id, DHCPClientClass.id != cc.id)
        )
    ).all()
    users = sorted(
        r.name
        for r in rows
        if cc.name in member_refs(r.match_expression) and class_families(r.address_family) & dropped
    )
    if users:
        raise HTTPException(
            status_code=409,
            detail=(
                f"Client class '{cc.name}' is named by the test of client class(es) "
                f"{', '.join(users[:5])}; after this change their daemon would not define "
                "it and Kea would refuse the whole configuration. Change those tests first."
            ),
        )


def class_families(family: str) -> set[str]:
    return {"ipv4", "ipv6"} if family == "dual" else {family}


async def _refuse_orphaned_pools(db: DB, cc: DHCPClientClass, family: str) -> None:
    """Refuse a family change that would leave a pool restricted to a class
    its daemon no longer defines (#1229). Kea accepts the reference, so
    nothing would fail: the pool would simply stop matching anyone."""
    dropped = class_families(cc.address_family) - class_families(family)
    if not dropped:
        return
    rows = (
        await db.execute(
            select(
                DHCPScope.name,
                DHCPPool.start_ip,
                DHCPPool.end_ip,
                DHCPScope.deleted_at.label("scope_deleted_at"),
                DHCPPool.deleted_at.label("pool_deleted_at"),
            )
            .join(DHCPScope, DHCPPool.scope_id == DHCPScope.id)
            .where(
                DHCPScope.group_id == cc.group_id,
                DHCPScope.address_family.in_(dropped),
                DHCPPool.class_restriction == cc.name,
            )
            .order_by(DHCPScope.name, DHCPPool.start_ip)
            # Trash too (#5130): a restore brings the pool back restricted to
            # a class its daemon no longer defines, and refuses.
            .execution_options(include_deleted=True)
        )
    ).all()
    if rows:
        # Same (scope, start, end) shape as ``pools_restricted_to``, so a
        # trashed pool reads "(scope, in Trash)" and gets the Trash way out:
        # its own edit answers 404 while it sits there.
        pools = [
            (
                (r.name or "") + (", in Trash" if r.scope_deleted_at or r.pool_deleted_at else ""),
                str(r.start_ip),
                str(r.end_ip),
            )
            for r in rows
        ]
        raise HTTPException(
            status_code=409,
            detail=(
                f"Client class '{cc.name}' restricts {len(rows)} pool(s) in "
                f"{'/'.join(sorted(dropped))} scopes ({describe_pools(pools)}); after this "
                "change their daemon would not define the class and those pools "
                "would match no client. Clear or change the pools' class first." + trash_hint(pools)
            ),
        )


async def refuse_if_name_referenced(
    db: DB, group_id: uuid.UUID, name: str, verb: str, *, exclude_class_id: uuid.UUID | None = None
) -> None:
    """409 while a pool (or another class's ``member()`` test) still names ``name`` (#2285).

    Refuse rather than cascade the rename: a pool's ``class_restriction`` is
    an operator decision (often a quarantine boundary), and silently
    rewriting it, or leaving it dangling, changes who a pool serves. Same
    posture as the DNS ACL reference guard and the family-change guard above.
    """
    pools = await pools_restricted_to(db, group_id, name, include_trashed=True)
    members = await classes_testing_membership(db, group_id, name, exclude_class_id)
    policies = await policies_testing_membership(db, group_id, name)
    if not pools and not members and not policies:
        return
    parts = []
    if pools:
        parts.append(f"{len(pools)} pool(s) ({describe_pools(pools)})")
    if members:
        parts.append(f"the test of client class(es) {', '.join(members[:5])}")
    if policies:
        parts.append(f"the match expression of device policy(ies) {', '.join(policies[:5])}")
    raise HTTPException(
        status_code=409,
        detail=(
            f"Cannot {verb} '{name}': it is still referenced by {' and '.join(parts)}. "
            "Kea accepts a reference to an undefined class and the pool would "
            "silently match no client. Clear or change those references first." + trash_hint(pools)
        ),
    )


@router.get("/server-groups/{group_id}/client-classes", response_model=list[ClientClassResponse])
async def list_classes(group_id: uuid.UUID, db: DB, _: CurrentUser) -> list[DHCPClientClass]:
    res = await db.execute(select(DHCPClientClass).where(DHCPClientClass.group_id == group_id))
    return list(res.scalars().all())


@router.post(
    "/server-groups/{group_id}/client-classes",
    response_model=ClientClassResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_class(
    group_id: uuid.UUID, body: ClientClassCreate, db: DB, user: CurrentUser
) -> DHCPClientClass:
    grp = await db.get(DHCPServerGroup, group_id)
    if grp is None:
        raise HTTPException(status_code=404, detail="DHCP server group not found")
    _check_name(body.name)
    existing = await db.execute(
        select(DHCPClientClass).where(
            DHCPClientClass.group_id == group_id, DHCPClientClass.name == body.name
        )
    )
    if existing.scalar_one_or_none():
        raise HTTPException(status_code=409, detail="A client class with that name exists")
    _check_test(body.match_expression, body.address_family)
    _check_test_structure(body.match_expression)
    await _check_members(db, group_id, body.name, body.match_expression, body.address_family)
    body.options = normalize_options(body.options)
    # A client class is rendered by Kea / FortiGate only: the Kea raw-code rule (#1296).
    await validate_dhcp_options(db, body.options, group_id=None, address_family=body.address_family)
    cc = DHCPClientClass(group_id=group_id, **body.model_dump())
    db.add(cc)
    await db.flush()
    write_audit(
        db,
        user=user,
        action="create",
        resource_type="dhcp_client_class",
        resource_id=str(cc.id),
        resource_display=cc.name,
        new_value=body.model_dump(mode="json"),
    )
    collect_wake(dhcp_group_channel(group_id))
    await db.commit()
    await db.refresh(cc)
    return cc


@router.put("/client-classes/{class_id}", response_model=ClientClassResponse)
async def update_class(
    class_id: uuid.UUID, body: ClientClassUpdate, db: DB, user: CurrentUser
) -> DHCPClientClass:
    cc = await db.get(DHCPClientClass, class_id)
    if cc is None:
        raise HTTPException(status_code=404, detail="Client class not found")
    changes = body.model_dump(exclude_none=True)
    family = changes.get("address_family", cc.address_family)
    family_changed = family != cc.address_family
    new_name = changes.get("name")
    if new_name is not None and new_name != cc.name:
        # Only a RENAME is checked: a row already stored with a reserved name
        # keeps saving its other fields (#2296).
        _check_name(new_name)
        dupe = await db.execute(
            select(DHCPClientClass.id).where(
                DHCPClientClass.group_id == cc.group_id, DHCPClientClass.name == new_name
            )
        )
        if dupe.first() is not None:
            raise HTTPException(status_code=409, detail="A client class with that name exists")
        await refuse_if_name_referenced(
            db, cc.group_id, cc.name, "rename client class", exclude_class_id=cc.id
        )
    if family_changed:
        await _refuse_orphaned_pools(db, cc, family)
    if family_changed or "match_expression" in changes:
        _check_test(changes.get("match_expression", cc.match_expression), family)
    # Only what changes is held to Kea's rules: an unrelated edit of a class an
    # older release stored must still save (the bundle leaves that class out).
    expression = changes.get("match_expression", cc.match_expression)
    if expression != cc.match_expression:
        _check_test_structure(expression)
    if family_changed:
        await _refuse_orphaned_tests(db, cc, family)
    if family_changed or expression != cc.match_expression:
        await _check_members(
            db, cc.group_id, new_name or cc.name, expression, family, exclude_id=cc.id
        )
    if "options" in changes or family_changed:
        # Validate only changed options (#597, #1228) vs the stored value —
        # unless the family changed, which makes every option new to it.
        options = (
            normalize_options(changes["options"]) if "options" in changes else cc.options or {}
        )
        await validate_dhcp_options(
            db,
            options,
            group_id=None,  # rendered by Kea / FortiGate only (#1296)
            address_family=family,
            previous=None if family_changed else cc.options or {},
        )
        if "options" in changes:
            changes["options"] = options
    before = snapshot(cc, changes)
    for k, v in changes.items():
        setattr(cc, k, v)
    write_audit(
        db,
        user=user,
        action="update",
        resource_type="dhcp_client_class",
        resource_id=str(cc.id),
        resource_display=cc.name,
        changed_fields=changed_keys(before, changes),
        new_value=body.model_dump(mode="json", exclude_none=True),
    )
    collect_wake(dhcp_group_channel(cc.group_id))
    await db.commit()
    await db.refresh(cc)
    return cc


@router.delete("/client-classes/{class_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_class(class_id: uuid.UUID, db: DB, user: CurrentUser) -> None:
    cc = await db.get(DHCPClientClass, class_id)
    if cc is None:
        raise HTTPException(status_code=404, detail="Client class not found")
    await refuse_if_name_referenced(
        db, cc.group_id, cc.name, "delete client class", exclude_class_id=cc.id
    )
    write_audit(
        db,
        user=user,
        action="delete",
        resource_type="dhcp_client_class",
        resource_id=str(cc.id),
        resource_display=cc.name,
    )
    collect_wake(dhcp_group_channel(cc.group_id))
    await db.delete(cc)
    await db.commit()
