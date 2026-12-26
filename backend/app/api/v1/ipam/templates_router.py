"""IPAM template classes — CRUD + apply/reapply (issue #26).

Templates STAMP block / subnet defaults onto carriers at apply
time. ``applies_to`` locks each template to one of the two
carriers — same template can't stamp both because the apply-time
semantics diverge.

Mounted under ``/ipam`` by the parent IPAM router.
"""

from __future__ import annotations

import re
import uuid
from datetime import datetime
from types import SimpleNamespace
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, BeforeValidator, Field, field_validator, model_validator
from sqlalchemy import func, or_, select
from sqlalchemy.exc import IntegrityError

from app.api.deps import DB, CurrentUser
from app.api.v1.dhcp._audit import write_audit
from app.core.dns_names import validate_fqdn
from app.core.name_templates import name_template_error
from app.core.permissions import (
    require_resource_permission,
    scoped_grant_refusal,
    user_has_permission,
)
from app.core.update_nulls import resolve_update_changes
from app.models.dns import DNS_TTL_MAX
from app.models.ipam import IPAMTemplate, IPBlock, Subnet
from app.services.ipam.templates import (
    TemplateError,
    apply_template_to_block,
    apply_template_to_subnet,
    carve_children,
    ddns_fields_set_by,
    find_block_instances,
    find_subnet_instances,
    planned_changes,
)
from app.services.ipam.zone_binding import (
    assert_zones_exist,
    check_zone_uuid,
    check_zone_uuid_list,
    stored_zone_uuid,
)
from app.services.lock_order import lock_ipam_spaces, require_live_target

router = APIRouter(
    prefix="/templates",
    tags=["ipam"],
    dependencies=[Depends(require_resource_permission("manage_ipam_templates"))],
)


# ── Schemas ──────────────────────────────────────────────────────────────


_VALID_APPLIES_TO = frozenset({"block", "subnet"})
_DDNS_POLICIES = frozenset(
    {"client_provided", "client_or_generated", "always_generate", "disabled"}
)
# Tokens supported in child-layout name templates (mirror of bulk-allocate).
_VALID_NAME_TOKENS = frozenset({"n", "oct1", "oct2", "oct3", "oct4"})
_NAME_TOKEN_RE = re.compile(r"\{([^{}:!]+)(?::[^{}]*)?\}")


def _validate_child_layout(layout: dict[str, Any] | None) -> dict[str, Any] | None:
    """Lightweight pre-validation of child_layout shape. Prefix vs.
    parent comparison happens at apply time when the carrier is
    known.
    """
    if layout is None:
        return None
    if not isinstance(layout, dict):
        raise ValueError("child_layout must be an object.")
    children = layout.get("children")
    if not isinstance(children, list) or not children:
        raise ValueError("child_layout.children must be a non-empty array.")
    cleaned_children: list[dict[str, Any]] = []
    for idx, raw in enumerate(children):
        if not isinstance(raw, dict):
            raise ValueError(f"child_layout.children[{idx}] must be an object.")
        prefix = raw.get("prefix")
        if not isinstance(prefix, int) or not (0 < prefix <= 128):
            raise ValueError(f"child_layout.children[{idx}].prefix must be an int in 1..128.")
        name_template = raw.get("name_template", "") or ""
        if not isinstance(name_template, str):
            raise ValueError(f"child_layout.children[{idx}].name_template must be a string.")
        if error := name_template_error(name_template):
            raise ValueError(f"child_layout.children[{idx}].name_template: {error}.")
        for token in _NAME_TOKEN_RE.findall(name_template):
            if token not in _VALID_NAME_TOKENS:
                raise ValueError(
                    f"child_layout.children[{idx}].name_template references "
                    f"unknown token {{{token}}}; valid: "
                    f"{sorted(_VALID_NAME_TOKENS)}"
                )
        entry: dict[str, Any] = {
            "prefix": prefix,
            "name_template": name_template,
            "description": raw.get("description", "") or "",
            "tags": raw.get("tags") or {},
            "custom_fields": raw.get("custom_fields") or {},
        }
        cleaned_children.append(entry)
    return {"children": cleaned_children}


def _validate_ddns_domain(v: Any) -> Any:
    """Same rule the subnet / block / space schemas apply (#597): the
    template stamps this onto them, so refuse here what their own update
    would refuse. ``None`` / empty pass through (the field is clearable)."""
    if v is None or (isinstance(v, str) and v.strip() == ""):
        return v
    return validate_fqdn(str(v), field="ddns_domain_override")


TemplateDDNSDomain = Annotated[str | None, BeforeValidator(_validate_ddns_domain)]


class IPAMTemplateBase(BaseModel):
    name: str = Field(min_length=1, max_length=255)
    description: str = ""
    applies_to: str
    tags: dict[str, Any] = {}
    custom_fields: dict[str, Any] = {}
    dns_group_id: uuid.UUID | None = None
    dns_zone_id: str | None = None
    dns_additional_zone_ids: list[str] = []
    dhcp_group_id: uuid.UUID | None = None
    ddns_enabled: bool = False
    ddns_hostname_policy: str = "client_or_generated"
    ddns_domain_override: TemplateDDNSDomain = None
    ddns_ttl: int | None = Field(None, ge=0, le=DNS_TTL_MAX)  # #2073
    child_layout: dict[str, Any] | None = None

    @field_validator("dns_zone_id")
    @classmethod
    def _v_dns_zone_id(cls, v: str | None) -> str | None:
        # The template stamps this onto a block / subnet: refuse a value that
        # names no zone rather than store it there (#2923).
        return check_zone_uuid(v, blank=None)

    @field_validator("dns_additional_zone_ids")
    @classmethod
    def _v_dns_additional_zone_ids(cls, v: list[str] | None) -> list[str] | None:
        return check_zone_uuid_list(v, field="dns_additional_zone_ids")

    @field_validator("applies_to")
    @classmethod
    def _v_applies_to(cls, v: str) -> str:
        if v not in _VALID_APPLIES_TO:
            raise ValueError(f"applies_to must be one of: {', '.join(sorted(_VALID_APPLIES_TO))}")
        return v

    @field_validator("ddns_hostname_policy")
    @classmethod
    def _v_ddns_policy(cls, v: str) -> str:
        if v not in _DDNS_POLICIES:
            raise ValueError(
                f"ddns_hostname_policy must be one of: " f"{', '.join(sorted(_DDNS_POLICIES))}"
            )
        return v

    @field_validator("child_layout")
    @classmethod
    def _v_child_layout(cls, v: dict[str, Any] | None) -> dict[str, Any] | None:
        return _validate_child_layout(v)

    @model_validator(mode="after")
    def _v_layout_only_for_blocks(self) -> IPAMTemplateBase:
        if self.child_layout is not None and self.applies_to != "block":
            raise ValueError("child_layout is only valid when applies_to='block'.")
        return self


class IPAMTemplateCreate(IPAMTemplateBase):
    pass


class IPAMTemplateUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=255)
    description: str | None = None
    # applies_to is intentionally NOT updatable — switching it would
    # invalidate every existing applied_template_id reference.
    tags: dict[str, Any] | None = None
    custom_fields: dict[str, Any] | None = None
    dns_group_id: uuid.UUID | None = None
    dns_zone_id: str | None = None
    dns_additional_zone_ids: list[str] | None = None
    dhcp_group_id: uuid.UUID | None = None
    ddns_enabled: bool | None = None
    ddns_hostname_policy: str | None = None
    ddns_domain_override: TemplateDDNSDomain = None
    ddns_ttl: int | None = Field(None, ge=0, le=DNS_TTL_MAX)  # #2073
    child_layout: dict[str, Any] | None = None
    # Disambiguates "set to null" (clear_*=True) from "field not
    # supplied" (None default of an optional field) for nullable
    # columns.
    clear_dns_group_id: bool = False
    clear_dhcp_group_id: bool = False
    clear_dns_zone_id: bool = False
    clear_dns_additional_zone_ids: bool = False
    clear_child_layout: bool = False
    clear_ddns_domain_override: bool = False
    clear_ddns_ttl: bool = False

    @field_validator("dns_zone_id")
    @classmethod
    def _v_dns_zone_id(cls, v: str | None) -> str | None:
        # The template stamps this onto a block / subnet: refuse a value that
        # names no zone rather than store it there (#2923).
        return check_zone_uuid(v, blank=None)

    @field_validator("dns_additional_zone_ids")
    @classmethod
    def _v_dns_additional_zone_ids(cls, v: list[str] | None) -> list[str] | None:
        return check_zone_uuid_list(v, field="dns_additional_zone_ids")

    @field_validator("ddns_hostname_policy")
    @classmethod
    def _v_ddns_policy(cls, v: str | None) -> str | None:
        if v is None:
            return None
        if v not in _DDNS_POLICIES:
            raise ValueError(
                f"ddns_hostname_policy must be one of: " f"{', '.join(sorted(_DDNS_POLICIES))}"
            )
        return v

    @field_validator("child_layout")
    @classmethod
    def _v_child_layout(cls, v: dict[str, Any] | None) -> dict[str, Any] | None:
        return _validate_child_layout(v)


class IPAMTemplateResponse(BaseModel):
    id: uuid.UUID
    name: str
    description: str
    applies_to: str
    tags: dict[str, Any]
    custom_fields: dict[str, Any]
    dns_group_id: uuid.UUID | None
    dns_zone_id: str | None
    dns_additional_zone_ids: list[str] | None
    dhcp_group_id: uuid.UUID | None
    ddns_enabled: bool
    ddns_hostname_policy: str
    ddns_domain_override: str | None
    ddns_ttl: int | None
    child_layout: dict[str, Any] | None
    applied_count: int = 0
    created_at: datetime
    modified_at: datetime

    model_config = {"from_attributes": True}


class TemplateApplyRequest(BaseModel):
    block_id: uuid.UUID | None = None
    subnet_id: uuid.UUID | None = None
    force: bool = False
    carve_children: bool = True

    @model_validator(mode="after")
    def _v_one_target(self) -> TemplateApplyRequest:
        if (self.block_id is None) == (self.subnet_id is None):
            raise ValueError("Exactly one of block_id / subnet_id must be supplied.")
        return self


class TemplateApplyResponse(BaseModel):
    template_id: uuid.UUID
    target_kind: str  # "block" | "subnet"
    target_id: uuid.UUID
    fields_written: list[str]
    children_carved: list[dict[str, Any]] = []
    # False when the target was not recorded as an instance of this template
    # (the caller may not write every value a reapply would stamp).
    instance_recorded: bool = True


class TemplateReapplySkip(BaseModel):
    target_id: uuid.UUID
    network: str
    reason: str


class TemplateReapplyAllResponse(BaseModel):
    template_id: uuid.UUID
    target_kind: str
    instances_total: int
    instances_processed: int
    instances_skipped: int
    # #5106 — instances this run did not reach because it had already
    # changed ``_REAPPLY_CAP`` of them. Instances are taken in a fixed order
    # and one that already matches the template costs no part of the cap, so
    # the next run passes over what this one stamped and reaches these.
    instances_remaining: int = 0
    # True exactly when ``instances_remaining`` is above zero.
    cap_reached: bool = False
    # #3895 — one row per skipped instance with the reason it was left as it
    # was (each instance is reapplied whole or not at all).
    skipped: list[TemplateReapplySkip] = []


# ── Helpers ──────────────────────────────────────────────────────────────


# Most instances one /reapply-all call changes; the rest wait for the next
# call. Bounds one request's transaction and the rows it holds locked.
_REAPPLY_CAP = 200


async def _serialize(db: Any, row: IPAMTemplate) -> IPAMTemplateResponse:
    if row.applies_to == "block":
        count = await db.scalar(
            select(func.count(IPBlock.id)).where(
                IPBlock.applied_template_id == row.id,
                IPBlock.deleted_at.is_(None),
            )
        )
    else:
        count = await db.scalar(
            select(func.count(Subnet.id)).where(
                Subnet.applied_template_id == row.id,
                Subnet.deleted_at.is_(None),
            )
        )
    resp = IPAMTemplateResponse.model_validate(row)
    resp.applied_count = int(count or 0)
    return resp


# The template columns a save holds the editor's rights on: the ones that point
# a carrier at another resource, the DDNS settings, and the carve layout.
_AUTHORED_FIELDS = (
    "dns_group_id",
    "dns_zone_id",
    "dns_additional_zone_ids",
    "dhcp_group_id",
    "ddns_domain_override",
    "ddns_enabled",
    "ddns_hostname_policy",
    "ddns_ttl",
    "child_layout",
)


def _as_carrier(values: dict[str, Any]) -> SimpleNamespace:
    """``values`` of those columns, under the names a block or subnet uses."""
    group_id = values.get("dns_group_id")
    zone = stored_zone_uuid(values.get("dns_zone_id"))
    extra = [stored_zone_uuid(z) for z in values.get("dns_additional_zone_ids") or []]
    domain = (values.get("ddns_domain_override") or "").rstrip(".").lower()
    return SimpleNamespace(
        dns_group_ids=[str(group_id)] if group_id else [],
        dns_zone_id=str(zone) if zone else None,
        dns_additional_zone_ids=[str(z) for z in extra if z],
        dhcp_server_group_id=values.get("dhcp_group_id"),
        ddns_domain_override=domain or None,
        ddns_enabled=bool(values.get("ddns_enabled")),
        ddns_hostname_policy=values.get("ddns_hostname_policy") or "client_or_generated",
        ddns_ttl=values.get("ddns_ttl"),
    )


async def _require_authoring_rights(
    db: DB,
    user: Any,
    applies_to: str,
    values: dict[str, Any],
    *,
    stored: dict[str, Any] | None = None,
) -> None:
    """403 when saving a template would name, change or clear something the
    caller could not by applying it: the rules of :func:`_require_apply_rules`,
    held against what the template stored before (the schema defaults on
    create). A value left as it was passes. Run before the existence check, so
    the answer does not depend on whether the named resource exists."""
    from app.api.v1.ipam.router import (  # noqa: PLC0415 — router includes this module
        _assert_scoped_item_bindings,
        _enforce_zone_token_scope,
    )

    old, new = _as_carrier(stored or {}), _as_carrier(values)
    old_zones = {old.dns_zone_id, *old.dns_additional_zone_ids}
    named_zones = {z for z in (new.dns_zone_id, *new.dns_additional_zone_ids) if z} - old_zones
    # The main zone is the one a subnet publishes into, so it is compared on its
    # own too: a zone that only moves between the two columns changes that.
    main_changed = old.dns_zone_id != new.dns_zone_id
    if main_changed and new.dns_zone_id:
        named_zones.add(new.dns_zone_id)
    named = sorted(named_zones)
    await _enforce_zone_token_scope(db, user, None, named)

    rtype = "ip_block" if applies_to == "block" else "subnet"
    fields: tuple[str, ...] = ("dns_group_ids", "dhcp_server_group_id", "ddns_domain_override")
    if rtype == "ip_block":
        # A grant scoped to one block cannot change its zones either, nor the
        # DDNS settings the subnets under it inherit.
        fields += (
            "dns_zone_id",
            "dns_additional_zone_ids",
            "ddns_enabled",
            "ddns_hostname_policy",
            "ddns_ttl",
        )
    _assert_scoped_item_bindings(user, rtype, vars(new), old, fields)
    if rtype == "ip_block":
        # A layout carves subnets, which the apply asks write on 'subnet' for.
        layout = values.get("child_layout")
        if layout is not None and layout != (stored or {}).get("child_layout"):
            _require_target_write(user, "subnet")
        return
    if user_has_permission(user, "write", "subnet"):
        return
    # DDNS settings that differ from the defaults turn an inheriting subnet's
    # DDNS inheritance off when applied (``_locks_ddns``).
    locking = ddns_fields_set_by(new)
    if locking and not ddns_fields_set_by(old):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=scoped_grant_refusal(locking[0], rtype),
        )
    for zone_id in named:
        if not user_has_permission(user, "write", "dns_zone", zone_id):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Permission denied: need 'write' on 'dns_zone' {zone_id}",
            )
    # A reapply takes a zone the template no longer names off every instance.
    removed = old_zones - {new.dns_zone_id, *new.dns_additional_zone_ids} - {None}
    if not all(user_has_permission(user, "write", "dns_zone", z) for z in removed):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Permission denied: need 'write' on every DNS zone this change "
            "removes from the template",
        )
    if (
        main_changed
        and old.dns_zone_id
        and not user_has_permission(user, "write", "dns_zone", old.dns_zone_id)
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Permission denied: need 'write' on the DNS zone this change "
            "takes off the template as its main zone",
        )


# ── Endpoints ────────────────────────────────────────────────────────────


@router.get("", response_model=list[IPAMTemplateResponse])
async def list_templates(
    current_user: CurrentUser,
    db: DB,
    applies_to: str | None = Query(default=None),
    search: str | None = Query(default=None),
) -> list[IPAMTemplateResponse]:
    stmt = select(IPAMTemplate).order_by(IPAMTemplate.name.asc())
    if applies_to is not None:
        if applies_to not in _VALID_APPLIES_TO:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"applies_to must be one of: {sorted(_VALID_APPLIES_TO)}",
            )
        stmt = stmt.where(IPAMTemplate.applies_to == applies_to)
    if search:
        like = f"%{search.lower()}%"
        stmt = stmt.where(
            or_(
                func.lower(IPAMTemplate.name).like(like),
                func.lower(IPAMTemplate.description).like(like),
            )
        )
    rows = (await db.execute(stmt)).scalars().all()
    return [await _serialize(db, r) for r in rows]


@router.post("", response_model=IPAMTemplateResponse, status_code=status.HTTP_201_CREATED)
async def create_template(
    body: IPAMTemplateCreate, current_user: CurrentUser, db: DB
) -> IPAMTemplateResponse:
    await _require_authoring_rights(db, current_user, body.applies_to, body.model_dump())
    await assert_zones_exist(db, [body.dns_zone_id, *(body.dns_additional_zone_ids or [])])
    row = IPAMTemplate(**body.model_dump())
    db.add(row)
    try:
        await db.flush()
    except IntegrityError as exc:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Template name {body.name!r} already exists.",
        ) from exc
    write_audit(
        db,
        user=current_user,
        action="create",
        resource_type="ipam_template",
        resource_id=str(row.id),
        resource_display=row.name,
        new_value=body.model_dump(mode="json"),
    )
    await db.commit()
    await db.refresh(row)
    return await _serialize(db, row)


@router.get("/{template_id}", response_model=IPAMTemplateResponse)
async def get_template(
    template_id: uuid.UUID, current_user: CurrentUser, db: DB
) -> IPAMTemplateResponse:
    row = await db.get(IPAMTemplate, template_id)
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Template not found")
    return await _serialize(db, row)


@router.put("/{template_id}", response_model=IPAMTemplateResponse)
async def update_template(
    template_id: uuid.UUID,
    body: IPAMTemplateUpdate,
    current_user: CurrentUser,
    db: DB,
) -> IPAMTemplateResponse:
    row = await db.get(IPAMTemplate, template_id)
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Template not found")
    changes = resolve_update_changes(
        body,
        # Nullable columns keep the old behaviour (a null on one clears it);
        # the ``clear_*`` flags are the documented way and are bools.
        clearable={
            "dns_group_id",
            "dns_zone_id",
            "dns_additional_zone_ids",
            "dhcp_group_id",
            "ddns_domain_override",
            "ddns_ttl",
            "child_layout",
        },
        non_nullable={
            "name",
            "description",
            "tags",
            "custom_fields",
            "ddns_enabled",
            "ddns_hostname_policy",
        },
    )
    clear_flags = {k: v for k, v in changes.items() if k.startswith("clear_") and v}
    direct_changes = {k: v for k, v in changes.items() if not k.startswith("clear_")}
    stored = {name: getattr(row, name) for name in _AUTHORED_FIELDS}
    saved = {
        name: None if clear_flags.get(f"clear_{name}") else direct_changes.get(name, value)
        for name, value in stored.items()
    }
    await _require_authoring_rights(db, current_user, row.applies_to, saved, stored=stored)
    await assert_zones_exist(
        db,
        [
            direct_changes.get("dns_zone_id"),
            *(direct_changes.get("dns_additional_zone_ids") or []),
        ],
        already=[row.dns_zone_id, *(row.dns_additional_zone_ids or [])],
    )
    old_state = {
        "name": row.name,
        "description": row.description,
        "tags": dict(row.tags) if row.tags else {},
        "custom_fields": dict(row.custom_fields) if row.custom_fields else {},
        "dns_group_id": str(row.dns_group_id) if row.dns_group_id else None,
        "dns_zone_id": row.dns_zone_id,
        "dns_additional_zone_ids": list(row.dns_additional_zone_ids or []),
        "dhcp_group_id": str(row.dhcp_group_id) if row.dhcp_group_id else None,
        "ddns_enabled": row.ddns_enabled,
        "ddns_hostname_policy": row.ddns_hostname_policy,
        "ddns_domain_override": row.ddns_domain_override,
        "ddns_ttl": row.ddns_ttl,
        "child_layout": row.child_layout,
    }
    for k, v in direct_changes.items():
        setattr(row, k, v)
    if clear_flags.get("clear_dns_group_id"):
        row.dns_group_id = None
    if clear_flags.get("clear_dhcp_group_id"):
        row.dhcp_group_id = None
    if clear_flags.get("clear_dns_zone_id"):
        row.dns_zone_id = None
    if clear_flags.get("clear_dns_additional_zone_ids"):
        row.dns_additional_zone_ids = None
    if clear_flags.get("clear_child_layout"):
        row.child_layout = None
    if clear_flags.get("clear_ddns_domain_override"):
        row.ddns_domain_override = None
    if clear_flags.get("clear_ddns_ttl"):
        row.ddns_ttl = None
    try:
        await db.flush()
    except IntegrityError as exc:
        await db.rollback()
        if str(getattr(exc.orig, "sqlstate", "") or "") != "23505":
            # Only a unique violation is a name conflict; anything else is a
            # bug and keeps the 500 main.py logs for it.
            raise
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Template name conflict.",
        ) from exc
    write_audit(
        db,
        user=current_user,
        action="update",
        resource_type="ipam_template",
        resource_id=str(row.id),
        resource_display=row.name,
        old_value=old_state,
        new_value=changes,
    )
    await db.commit()
    await db.refresh(row)
    return await _serialize(db, row)


@router.delete("/{template_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_template(template_id: uuid.UUID, current_user: CurrentUser, db: DB) -> None:
    row = await db.get(IPAMTemplate, template_id)
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Template not found")
    write_audit(
        db,
        user=current_user,
        action="delete",
        resource_type="ipam_template",
        resource_id=str(row.id),
        resource_display=row.name,
    )
    await db.delete(row)
    await db.commit()
    return None


def _require_target_write(
    user: Any, resource_type: str, resource_id: uuid.UUID | None = None
) -> None:
    """403 unless ``user`` may write the block or subnet a template is stamped
    onto (#3058). The router gate asks only ``manage_ipam_templates``, which
    is the right to author templates, not to change the blocks and subnets
    they are applied to (nor to carve new subnets into a block)."""
    if not user_has_permission(user, "write", resource_type, resource_id):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Permission denied: need 'write' on '{resource_type}'",
        )


async def _require_apply_rules(
    db: DB, user: Any, template: IPAMTemplate, target: IPBlock | Subnet, *, force: bool
) -> None:
    """403 when stamping ``template`` onto ``target`` would make a change the
    caller could not make by editing the block or subnet: the checks are the
    ones ``update_block`` / ``update_subnet`` run, on the columns the apply
    would change."""
    from app.api.v1.ipam.router import (  # noqa: PLC0415 — router includes this module
        _BLOCK_BINDING_FIELDS,
        _assert_scoped_item_bindings,
        _assert_scoped_subnet_changes,
        _enforce_zone_token_scope,
    )

    changes = planned_changes(template, target, force=force)
    zones = [changes.get("dns_zone_id"), *(changes.get("dns_additional_zone_ids") or [])]
    if isinstance(target, Subnet):
        await _enforce_zone_token_scope(db, user, target, zones)
        await _assert_scoped_subnet_changes(db, user, target, changes)
    else:
        # No null-is-noop set: a null the apply stamps clears the column.
        _assert_scoped_item_bindings(user, "ip_block", changes, target, _BLOCK_BINDING_FIELDS)
        await _enforce_zone_token_scope(
            db,
            user,
            None,
            zones,
            already=[target.dns_zone_id, *(target.dns_additional_zone_ids or [])],
        )


async def may_record_instance(
    db: DB, user: Any, template: IPAMTemplate, target: IPBlock | Subnet
) -> bool:
    """Whether ``target`` may be recorded as an instance of ``template``.

    /reapply-all stamps every recorded instance with force, under the rights
    of whoever runs it. So a target is recorded only when ``user`` could do
    that forced stamp (and, for a block layout, the carve) themselves."""
    try:
        if isinstance(target, IPBlock) and template.child_layout is not None:
            _require_target_write(user, "subnet")
        await _require_apply_rules(db, user, template, target, force=True)
    except HTTPException as exc:
        if exc.status_code != status.HTTP_403_FORBIDDEN:
            raise
        return False
    return True


@router.post("/{template_id}/apply", response_model=TemplateApplyResponse)
async def apply_template(
    template_id: uuid.UUID,
    body: TemplateApplyRequest,
    current_user: CurrentUser,
    db: DB,
) -> TemplateApplyResponse:
    template = await db.get(IPAMTemplate, template_id)
    if template is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Template not found")

    if body.block_id is not None:
        if template.applies_to != "block":
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"Template applies to {template.applies_to!r}, not 'block'.",
            )
        block = await db.get(IPBlock, body.block_id)
        if block is None or block.deleted_at is not None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Block not found")
        _require_target_write(current_user, "ip_block", block.id)
        if body.carve_children and template.child_layout is not None:
            _require_target_write(current_user, "subnet")
        await _require_apply_rules(db, current_user, template, block, force=body.force)
        if body.carve_children and template.child_layout is not None:
            # #6273 — before the template writes the block row.
            await lock_ipam_spaces(db, [block.space_id])
            await require_live_target(db, block.space_id, block.id)
        record = await may_record_instance(db, current_user, template, block)
        try:
            written = apply_template_to_block(template, block, force=body.force, record=record)
        except TemplateError as exc:
            raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
        carved: list[dict[str, Any]] = []
        if body.carve_children and template.child_layout is not None:
            try:
                results = await carve_children(db, template, block)
            except TemplateError as exc:
                await db.rollback()
                raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
            carved = [{"cidr": r.cidr, "name": r.name, "skipped": r.skipped} for r in results]
        write_audit(
            db,
            user=current_user,
            action="apply",
            resource_type="ipam_template",
            resource_id=str(template.id),
            resource_display=template.name,
            new_value={
                "target_kind": "block",
                "target_id": str(block.id),
                "fields_written": written,
                "children_carved": carved,
                "force": body.force,
                "instance_recorded": block.applied_template_id == template.id,
            },
        )
        await db.commit()
        return TemplateApplyResponse(
            template_id=template.id,
            target_kind="block",
            target_id=block.id,
            fields_written=written,
            children_carved=carved,
            instance_recorded=block.applied_template_id == template.id,
        )

    # subnet target
    if template.applies_to != "subnet":
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Template applies to {template.applies_to!r}, not 'subnet'.",
        )
    subnet = await db.get(Subnet, body.subnet_id)
    if subnet is None or subnet.deleted_at is not None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Subnet not found")
    _require_target_write(current_user, "subnet", subnet.id)
    await _require_apply_rules(db, current_user, template, subnet, force=body.force)
    record = await may_record_instance(db, current_user, template, subnet)
    try:
        written = apply_template_to_subnet(template, subnet, force=body.force, record=record)
    except TemplateError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
    write_audit(
        db,
        user=current_user,
        action="apply",
        resource_type="ipam_template",
        resource_id=str(template.id),
        resource_display=template.name,
        new_value={
            "target_kind": "subnet",
            "target_id": str(subnet.id),
            "fields_written": written,
            "force": body.force,
            "instance_recorded": subnet.applied_template_id == template.id,
        },
    )
    await db.commit()
    return TemplateApplyResponse(
        template_id=template.id,
        target_kind="subnet",
        target_id=subnet.id,
        fields_written=written,
        instance_recorded=subnet.applied_template_id == template.id,
    )


@router.post("/{template_id}/reapply-all", response_model=TemplateReapplyAllResponse)
async def reapply_all(
    template_id: uuid.UUID, current_user: CurrentUser, db: DB
) -> TemplateReapplyAllResponse:
    """Stamp the template across its recorded instances with
    ``force=True``, changing at most ``_REAPPLY_CAP`` of them per call.
    Instances come in a fixed order and one that already matches the
    template does not count, so a rerun reaches the ones an earlier run
    left (#5106); ``instances_remaining`` says how many that is. Each
    instance runs in its own savepoint, so one refused instance never
    undoes the others.
    """
    template = await db.get(IPAMTemplate, template_id)
    if template is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Template not found")

    # Every recorded instance is rewritten, so type-level write on the
    # instances' type (and on subnets, where the layout carves children).
    if template.applies_to == "block":
        _require_target_write(current_user, "ip_block")
        if template.child_layout is not None:
            _require_target_write(current_user, "subnet")
    else:
        _require_target_write(current_user, "subnet")

    instances: list[IPBlock | Subnet] = []
    if template.applies_to == "block":
        instances.extend(await find_block_instances(db, template.id))
    else:
        instances.extend(await find_subnet_instances(db, template.id))
    total = len(instances)
    if template.child_layout is not None:
        # #6273 — every space a carve can write in, before the first row lock.
        await lock_ipam_spaces(db, [i.space_id for i in instances if isinstance(i, IPBlock)])
        # A block trashed while this waited must not be carved into.
        live = set(
            await db.scalars(
                select(IPBlock.id).where(
                    IPBlock.id.in_([i.id for i in instances]), IPBlock.deleted_at.is_(None)
                )
            )
        )
        instances = [i for i in instances if not isinstance(i, IPBlock) or i.id in live]
        total = len(instances)

    async def _stamp_one(target: IPBlock | Subnet) -> bool:
        """Stamp one instance; True when that changed anything."""
        await _require_apply_rules(db, current_user, template, target, force=True)
        if isinstance(target, IPBlock):
            written = apply_template_to_block(template, target, force=True)
            if template.child_layout is not None:
                carved = await carve_children(db, template, target)
                return bool(written) or any(not c.skipped for c in carved)
            return bool(written)
        return bool(apply_template_to_subnet(template, target, force=True))

    # #5106 — at most ``_REAPPLY_CAP`` instances are changed per call.
    # The lists come in a fixed order and an instance that already matches
    # the template is not counted, so every run moves on to the next ones
    # and the last run says none is left. A skipped instance is not counted
    # either, so instances that cannot be stamped never stall the rest.
    processed = 0
    changed = 0
    remaining = 0
    skipped_rows: list[TemplateReapplySkip] = []
    for idx, target in enumerate(instances):
        if changed >= _REAPPLY_CAP:
            remaining = total - idx
            break
        # Whole-or-nothing per instance (#3895): the stamp and the carve
        # share a savepoint, so a refused carve leaves the block's own
        # fields as they were instead of committing the stamp alone.
        try:
            async with db.begin_nested():
                did_change = await _stamp_one(target)
            processed += 1
            if did_change:
                changed += 1
        except (TemplateError, HTTPException) as exc:
            await db.refresh(target)
            skipped_rows.append(
                TemplateReapplySkip(
                    target_id=target.id,
                    network=str(target.network),
                    reason=str(exc.detail if isinstance(exc, HTTPException) else exc),
                )
            )
    write_audit(
        db,
        user=current_user,
        action="reapply_all",
        resource_type="ipam_template",
        resource_id=str(template.id),
        resource_display=template.name,
        new_value={
            "target_kind": template.applies_to,
            "instances_total": total,
            "instances_processed": processed,
            "instances_skipped": len(skipped_rows),
            "instances_changed": changed,
            "instances_remaining": remaining,
            "skipped": [r.model_dump(mode="json") for r in skipped_rows],
        },
    )
    await db.commit()
    return TemplateReapplyAllResponse(
        template_id=template.id,
        target_kind=template.applies_to,
        instances_total=total,
        instances_processed=processed,
        instances_skipped=len(skipped_rows),
        instances_remaining=remaining,
        cap_reached=remaining > 0,
        skipped=skipped_rows,
    )
