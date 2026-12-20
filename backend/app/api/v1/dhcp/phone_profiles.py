"""VoIP phone profile CRUD — group-scoped (issue #112 phase 1).

A phone profile bundles a vendor-class-id substring match + a curated
DHCP option set under a name that can be attached to one or more DHCP
scopes via the ``dhcp_phone_profile_scope`` join table. The Kea driver
emits one client-class per profile on the next bundle push.

Match-list semantics are simpler than PXE — a phone profile carries a
single ``vendor_class_match`` substring (option-60 prefix) plus the
option set. The starter-pack endpoint pre-populates the five most
common vendor recipes from the curated VoIP options catalog.

The starter pack is **opt-in**, not auto-seeded — operators who don't
need VoIP shouldn't see phantom profiles cluttering the UI.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import DB, CurrentUser
from app.api.v1.dhcp._audit import write_audit
from app.core.agent_wake import collect_wake, dhcp_group_channel
from app.core.permissions import require_resource_permission
from app.core.update_nulls import changed_keys, resolve_update_changes, snapshot
from app.models.dhcp import (
    DHCPPhoneProfile,
    DHCPPhoneProfileScope,
    DHCPScope,
    DHCPServerGroup,
)
from app.services.dhcp.class_refs import (
    describe_pools,
    phone_class_name,
    phone_profile_rendered,
    pools_restricted_to,
    trash_hint,
)
from app.services.dhcp.option_validation import (
    check_vendor_class_match,
    validate_phone_options,
)
from app.services.dhcp.voip_options import load_catalog as load_voip_catalog

router = APIRouter(
    tags=["dhcp"],
    dependencies=[
        Depends(require_resource_permission("dhcp_scope", audit_resource_type="dhcp_phone_profile"))
    ],
)


# ── Schemas ─────────────────────────────────────────────────────────────────


class PhoneOptionInput(BaseModel):
    """One DHCP option delivered when a phone profile match fires.

    ``code`` is the DHCP option-code (e.g. 66 for tftp-server-name) and
    decides what is delivered (#1294). ``name`` is a label; a canonical
    SpatiumDDI name that contradicts the code is refused. ``value`` is the
    Kea-format string: an address, a hostname or URL, or plain hex digits
    with no ``0x`` for a binary option such as 43.
    """

    code: int = Field(..., ge=1, le=254)
    name: str | None = None
    value: str = Field(..., max_length=2048)


class PhoneOptionResponse(BaseModel):
    code: int
    name: str | None = None
    value: str


class PhoneProfileCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=255)
    description: str = ""
    enabled: bool = True
    vendor: str | None = Field(default=None, max_length=64)
    vendor_class_match: str | None = Field(default=None, max_length=255)
    option_set: list[PhoneOptionInput] = []
    tags: dict[str, Any] = {}

    _vendor_match = field_validator("vendor_class_match")(check_vendor_class_match)
    # Optional: attach to scopes immediately on create. Each id must
    # belong to the same DHCPServerGroup as the profile.
    scope_ids: list[uuid.UUID] = []


class PhoneProfileUpdate(BaseModel):
    name: str | None = Field(None, min_length=1, max_length=255)
    description: str | None = None
    enabled: bool | None = None
    vendor: str | None = Field(None, max_length=64)
    vendor_class_match: str | None = Field(None, max_length=255)
    option_set: list[PhoneOptionInput] | None = None
    tags: dict[str, Any] | None = None

    _vendor_match = field_validator("vendor_class_match")(check_vendor_class_match)


class PhoneProfileResponse(BaseModel):
    id: uuid.UUID
    group_id: uuid.UUID
    name: str
    description: str
    enabled: bool
    vendor: str | None
    vendor_class_match: str | None
    option_set: list[PhoneOptionResponse]
    tags: dict[str, Any]
    scope_ids: list[uuid.UUID]
    created_at: datetime
    modified_at: datetime


class PhoneProfileScopeAttach(BaseModel):
    scope_ids: list[uuid.UUID]
    # Optimistic-concurrency marker (#5798): the ``scope_ids`` the caller read.
    # When the live attachments differ the PUT answers 409 and changes nothing.
    # Omitted = replace unconditionally.
    expected_scope_ids: list[uuid.UUID] | None = None


def _check_options(
    rows: list[dict], *, previous: Any = None, going_live: bool, enabled: bool = False
) -> None:
    """422 naming the first option Kea could not load (#1294). A profile being
    enabled gets the full check, placeholders included; any other edit checks
    only the options it changes, so a stored profile stays editable. A changed
    option on an enabled profile may not be a placeholder either."""
    try:
        validate_phone_options(rows, previous=previous, going_live=going_live, enabled=enabled)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


def _option_set_payload(rows: list[PhoneOptionInput]) -> list[dict]:
    return [r.model_dump() for r in rows]


def _to_option_response(rows: list[dict]) -> list[PhoneOptionResponse]:
    out: list[PhoneOptionResponse] = []
    for r in rows or []:
        try:
            out.append(
                PhoneOptionResponse(
                    code=int(r.get("code", 0)),
                    name=r.get("name"),
                    value=str(r.get("value", "")),
                )
            )
        except (TypeError, ValueError):
            continue
    return out


async def _scope_ids_for(db: DB, profile_id: uuid.UUID) -> list[uuid.UUID]:
    """The profile's live scopes (#3448). Selected through ``DHCPScope``, so
    the soft-delete filter leaves out a scope in the Trash: the profile reads
    what it can be saved with (``_validate_scope_ids`` cannot see that scope
    either), as the bundle renders it. The attachment row itself stays, so a
    restored scope comes back attached."""
    res = await db.execute(
        select(DHCPScope.id)
        .join(DHCPPhoneProfileScope, DHCPPhoneProfileScope.scope_id == DHCPScope.id)
        .where(DHCPPhoneProfileScope.profile_id == profile_id)
    )
    return [row[0] for row in res.all()]


async def _to_response(db: DB, p: DHCPPhoneProfile) -> PhoneProfileResponse:
    return PhoneProfileResponse(
        id=p.id,
        group_id=p.group_id,
        name=p.name,
        description=p.description,
        enabled=p.enabled,
        vendor=p.vendor,
        vendor_class_match=p.vendor_class_match,
        option_set=_to_option_response(list(p.option_set or [])),
        tags=dict(p.tags or {}),
        scope_ids=await _scope_ids_for(db, p.id),
        created_at=p.created_at,
        modified_at=p.modified_at,
    )


async def _validate_scope_ids(db: DB, group_id: uuid.UUID, scope_ids: list[uuid.UUID]) -> None:
    if not scope_ids:
        return
    # ``group_id``, not ``server_group_id`` — the latter is not a column on
    # DHCPScope, so every call with a non-empty ``scope_ids`` raised
    # AttributeError and answered 500 (#923). The validation this function
    # exists to perform therefore never ran: assigning a phone profile to any
    # scope at all was unreachable. mypy does not catch an unknown attribute
    # on a declarative model, which is why this survived review.
    res = await db.execute(
        select(DHCPScope.id).where(DHCPScope.id.in_(scope_ids), DHCPScope.group_id == group_id)
    )
    found = {row[0] for row in res.all()}
    missing = [str(s) for s in scope_ids if s not in found]
    if missing:
        raise HTTPException(
            status_code=422,
            detail=f"Scopes not found in this group: {', '.join(missing)}",
        )


async def refuse_if_phone_class_stops_rendering(
    db: AsyncSession,
    p: DHCPPhoneProfile,
    verb: str,
    *,
    enabled: bool | None = None,
    scope_ids: list[uuid.UUID] | None = None,
    exclude_scope_id: uuid.UUID | None = None,
    always: bool = False,
) -> None:
    """409 when a change would stop the bundle defining the profile's class
    (disabled, deleted, or left attached to no active scope) while a pool's
    ``class_restriction`` names it (#3388). Kea accepts the reference and the
    pool silently matches no client. The arguments describe the pending change
    (``phone_profile_rendered``); ``always`` is the delete, which takes the
    class away whatever the profile's state. Only the transition is refused
    otherwise: a profile that renders nothing today can still be tidied up.
    ``exclude_scope_id``'s own pools leave with that scope, so they don't
    count."""
    # A disable counts the Trash: a restore re-attaches the profile and brings
    # its pools back, to a class a disabled profile no longer renders (#4362).
    # A detach leaves a trashed scope's attachment (and so its class) alone.
    trashed = always or enabled is False
    if not always:
        if not await phone_profile_rendered(db, p, include_trashed=trashed):
            return
        if await phone_profile_rendered(
            db,
            p,
            enabled=enabled,
            scope_ids=scope_ids,
            exclude_scope_id=exclude_scope_id,
        ):
            return
    name = phone_class_name(p.id)
    pools = await pools_restricted_to(
        db, p.group_id, name, exclude_scope_id=exclude_scope_id, include_trashed=trashed
    )
    if pools:
        raise HTTPException(
            status_code=409,
            detail=(
                f"Cannot {verb}: phone profile '{p.name}' generates class '{name}', which is "
                f"still referenced by {len(pools)} pool(s) ({describe_pools(pools)}). Kea "
                "accepts a reference to an undefined class and the pool would silently "
                "match no client. Clear or change those references first." + trash_hint(pools)
            ),
        )


async def refuse_scope_removal_orphaning_classes(
    db: AsyncSession, scope: DHCPScope, verb: str
) -> None:
    """409 when deleting or deactivating ``scope`` would drop a phone class a
    pool in ANOTHER scope still names (#3388): the class renders only while
    an enabled profile is attached to an active scope. PXE classes need no
    check here: one is evaluated only in the scopes bound to its profile
    (#2731), so the pools that use it are this scope's own and leave with it."""
    if not scope.is_active:
        return
    profiles = (
        (
            await db.execute(
                select(DHCPPhoneProfile)
                .join(
                    DHCPPhoneProfileScope,
                    DHCPPhoneProfileScope.profile_id == DHCPPhoneProfile.id,
                )
                .where(DHCPPhoneProfileScope.scope_id == scope.id)
                .order_by(DHCPPhoneProfile.name)
            )
        )
        .scalars()
        .all()
    )
    for p in profiles:
        await refuse_if_phone_class_stops_rendering(db, p, verb, exclude_scope_id=scope.id)


# ── Endpoints ───────────────────────────────────────────────────────────────


@router.get(
    "/server-groups/{group_id}/phone-profiles",
    response_model=list[PhoneProfileResponse],
)
async def list_profiles(group_id: uuid.UUID, db: DB, _: CurrentUser) -> list[PhoneProfileResponse]:
    res = await db.execute(
        select(DHCPPhoneProfile)
        .where(DHCPPhoneProfile.group_id == group_id)
        .order_by(DHCPPhoneProfile.name)
    )
    profiles = list(res.scalars().all())
    return [await _to_response(db, p) for p in profiles]


@router.post(
    "/server-groups/{group_id}/phone-profiles",
    response_model=PhoneProfileResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_profile(
    group_id: uuid.UUID,
    body: PhoneProfileCreate,
    db: DB,
    user: CurrentUser,
) -> PhoneProfileResponse:
    grp = await db.get(DHCPServerGroup, group_id)
    if grp is None:
        raise HTTPException(status_code=404, detail="DHCP server group not found")

    existing = await db.execute(
        select(DHCPPhoneProfile).where(
            DHCPPhoneProfile.group_id == group_id,
            DHCPPhoneProfile.name == body.name,
        )
    )
    if existing.scalar_one_or_none():
        raise HTTPException(status_code=409, detail="A phone profile with that name exists")

    await _validate_scope_ids(db, group_id, body.scope_ids)
    _check_options(_option_set_payload(body.option_set), going_live=body.enabled)

    prof = DHCPPhoneProfile(
        group_id=group_id,
        name=body.name,
        description=body.description,
        enabled=body.enabled,
        vendor=body.vendor,
        vendor_class_match=body.vendor_class_match,
        option_set=_option_set_payload(body.option_set),
        tags=dict(body.tags or {}),
    )
    db.add(prof)
    await db.flush()

    for sid in body.scope_ids:
        db.add(DHCPPhoneProfileScope(profile_id=prof.id, scope_id=sid))
    await db.flush()

    write_audit(
        db,
        user=user,
        action="create",
        resource_type="dhcp_phone_profile",
        resource_id=str(prof.id),
        resource_display=prof.name,
        new_value={
            "name": prof.name,
            "vendor": prof.vendor,
            "vendor_class_match": prof.vendor_class_match,
            "option_count": len(body.option_set),
            "scope_count": len(body.scope_ids),
        },
    )
    collect_wake(dhcp_group_channel(group_id))
    await db.commit()
    await db.refresh(prof)
    return await _to_response(db, prof)


@router.get("/phone-profiles/{profile_id}", response_model=PhoneProfileResponse)
async def get_profile(profile_id: uuid.UUID, db: DB, _: CurrentUser) -> PhoneProfileResponse:
    prof = await db.get(DHCPPhoneProfile, profile_id)
    if prof is None:
        raise HTTPException(status_code=404, detail="Phone profile not found")
    return await _to_response(db, prof)


@router.put("/phone-profiles/{profile_id}", response_model=PhoneProfileResponse)
async def update_profile(
    profile_id: uuid.UUID,
    body: PhoneProfileUpdate,
    db: DB,
    user: CurrentUser,
) -> PhoneProfileResponse:
    prof = await db.get(DHCPPhoneProfile, profile_id)
    if prof is None:
        raise HTTPException(status_code=404, detail="Phone profile not found")

    # #1563 — explicit null clears vendor / vendor_class_match; null for
    # a NOT NULL column is a 422.
    payload = resolve_update_changes(
        body,
        clearable={"vendor", "vendor_class_match"},
        non_nullable={"name", "description", "enabled", "option_set", "tags"},
    )
    if "name" in payload and payload["name"] != prof.name:
        clash = await db.execute(
            select(DHCPPhoneProfile).where(
                DHCPPhoneProfile.group_id == prof.group_id,
                DHCPPhoneProfile.name == payload["name"],
                DHCPPhoneProfile.id != prof.id,
            )
        )
        if clash.scalar_one_or_none():
            raise HTTPException(status_code=409, detail="A phone profile with that name exists")

    going_live = bool(payload.get("enabled")) and not prof.enabled
    if "option_set" in payload:
        payload["option_set"] = _option_set_payload(body.option_set or [])
        _check_options(
            payload["option_set"],
            previous=prof.option_set or [],
            going_live=going_live,
            enabled=bool(payload.get("enabled", prof.enabled)),
        )
    elif going_live:
        _check_options(prof.option_set or [], going_live=True)
    if "tags" in payload:
        payload["tags"] = dict(payload["tags"] or {})

    if payload.get("enabled") is False:
        await refuse_if_phone_class_stops_rendering(
            db, prof, f"disable phone profile '{prof.name}'", enabled=False
        )

    before = snapshot(prof, payload)
    for k, v in payload.items():
        setattr(prof, k, v)

    write_audit(
        db,
        user=user,
        action="update",
        resource_type="dhcp_phone_profile",
        resource_id=str(prof.id),
        resource_display=prof.name,
        changed_fields=changed_keys(before, payload),
        new_value=body.model_dump(mode="json", exclude_unset=True),
    )
    collect_wake(dhcp_group_channel(prof.group_id))
    await db.commit()
    await db.refresh(prof)
    return await _to_response(db, prof)


@router.delete("/phone-profiles/{profile_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_profile(profile_id: uuid.UUID, db: DB, user: CurrentUser) -> None:
    prof = await db.get(DHCPPhoneProfile, profile_id)
    if prof is None:
        raise HTTPException(status_code=404, detail="Phone profile not found")
    await refuse_if_phone_class_stops_rendering(
        db, prof, f"delete phone profile '{prof.name}'", always=True
    )

    write_audit(
        db,
        user=user,
        action="delete",
        resource_type="dhcp_phone_profile",
        resource_id=str(prof.id),
        resource_display=prof.name,
    )
    collect_wake(dhcp_group_channel(prof.group_id))
    await db.delete(prof)
    await db.commit()


@router.put(
    "/phone-profiles/{profile_id}/scopes",
    response_model=PhoneProfileResponse,
)
async def replace_scope_attachments(
    profile_id: uuid.UUID,
    body: PhoneProfileScopeAttach,
    db: DB,
    user: CurrentUser,
) -> PhoneProfileResponse:
    """Replace the profile's scope attachments with the provided list.

    Atomic — passes through validation that every scope id belongs to
    the same group as the profile, then detaches the live scopes left out
    and attaches the new ones in one transaction. A scope in the Trash is
    neither listed nor accepted, so its attachment is left as it is (#3448).

    ``expected_scope_ids`` (#5798), when sent, must equal the live attachments
    or the write is refused with 409; a client sending none replaces as before.
    """
    # Row lock (#5798): two PUTs carrying the same expected list serialize
    # here, so the second one reads the first one's commit and is refused.
    prof = await db.get(DHCPPhoneProfile, profile_id, with_for_update=True)
    if prof is None:
        raise HTTPException(status_code=404, detail="Phone profile not found")

    await _validate_scope_ids(db, prof.group_id, body.scope_ids)

    # #3367 — an untouched Save re-sends the same list. Nothing to rewrite,
    # audit or wake agents for.
    current = set(await _scope_ids_for(db, profile_id))
    if body.expected_scope_ids is not None and current != set(body.expected_scope_ids):
        expected = set(body.expected_scope_ids)
        raise HTTPException(
            status_code=409,
            detail={
                "code": "SCOPE_ATTACHMENTS_CONFLICT",
                "message": (
                    "Another client changed this profile's scopes since you read them. "
                    "Reload to see the current list."
                ),
                "attached_meanwhile": sorted(str(s) for s in current - expected),
                "detached_meanwhile": sorted(str(s) for s in expected - current),
                "current_scope_ids": sorted(str(s) for s in current),
            },
        )
    if current == set(body.scope_ids):
        return await _to_response(db, prof)
    await refuse_if_phone_class_stops_rendering(
        db,
        prof,
        f"detach phone profile '{prof.name}' from its last active scope",
        scope_ids=list(body.scope_ids),
    )

    # #3448: only the live attachments are replaced. A Trash scope's row
    # stays, so a save made meanwhile does not detach it from its restore.
    dropped = current - set(body.scope_ids)
    if dropped:
        await db.execute(
            delete(DHCPPhoneProfileScope).where(
                DHCPPhoneProfileScope.profile_id == profile_id,
                DHCPPhoneProfileScope.scope_id.in_(list(dropped)),
            )
        )
    for sid in dict.fromkeys(body.scope_ids):
        if sid not in current:
            db.add(DHCPPhoneProfileScope(profile_id=profile_id, scope_id=sid))

    write_audit(
        db,
        user=user,
        action="update",
        resource_type="dhcp_phone_profile",
        resource_id=str(prof.id),
        resource_display=prof.name,
        changed_fields=["scope_attachments"],
        new_value={"scope_count": len(set(body.scope_ids))},
    )
    collect_wake(dhcp_group_channel(prof.group_id))
    await db.commit()
    await db.refresh(prof)
    return await _to_response(db, prof)


# ── Starter pack ────────────────────────────────────────────────────────────


@router.post(
    "/server-groups/{group_id}/phone-profiles/seed-starter-pack",
    response_model=list[PhoneProfileResponse],
)
async def seed_starter_pack(
    group_id: uuid.UUID,
    db: DB,
    user: CurrentUser,
) -> list[PhoneProfileResponse]:
    """Seed the curated 9-vendor starter pack into this group.

    Each entry is created **disabled** so operators can review the
    options + add their own provisioning-server values before the
    profile starts firing on the wire. Skips any vendor whose name
    already exists in the group (idempotent — safe to re-run).

    The provisioning-server values are placeholders (``CHANGE-ME``)
    that operators must override; the catalog populates the option
    *codes* + *names*, not the operator-supplied data.
    """
    grp = await db.get(DHCPServerGroup, group_id)
    if grp is None:
        raise HTTPException(status_code=404, detail="DHCP server group not found")

    existing = await db.execute(
        select(DHCPPhoneProfile.name).where(DHCPPhoneProfile.group_id == group_id)
    )
    have_names = {row[0] for row in existing.all()}

    out: list[DHCPPhoneProfile] = []
    for vendor in load_voip_catalog():
        if vendor.vendor in have_names:
            continue
        prof = DHCPPhoneProfile(
            group_id=group_id,
            name=vendor.vendor,
            description=vendor.description,
            enabled=False,
            vendor=vendor.vendor,
            vendor_class_match=vendor.match_hint or None,
            option_set=[
                {"code": o.code, "name": o.name, "value": "CHANGE-ME"} for o in vendor.options
            ],
            tags={},
        )
        db.add(prof)
        out.append(prof)

    if out:
        await db.flush()
        write_audit(
            db,
            user=user,
            action="create",
            resource_type="dhcp_phone_profile",
            resource_id=str(group_id),
            resource_display=f"Starter pack for {grp.name}",
            new_value={"seeded_count": len(out)},
        )
        collect_wake(dhcp_group_channel(group_id))
        await db.commit()

    return [await _to_response(db, p) for p in out]
