"""Custom field definitions — admin CRUD (superadmin only for writes)."""

from __future__ import annotations

import uuid

import structlog
from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, field_validator, model_validator
from sqlalchemy import select

from app.api.deps import DB, CurrentUser
from app.core.permissions import (
    _record_denial,
    _token_covers_type,
    has_any_grant_for,
    method_action_for_request,
    user_has_permission,
)
from app.core.update_nulls import resolve_update_changes
from app.models.audit import AuditLog
from app.models.auth import User
from app.models.ipam import CustomFieldDefinition

logger = structlog.get_logger(__name__)
_VALID_RESOURCE_TYPES = {"ip_space", "ip_block", "subnet", "ip_address"}


def _definition_read_types(user: User, resource_type: str | None) -> list[str]:
    """The IPAM types whose field definitions ``user`` may read without the
    ``custom_field`` grant: the ones it may read or write rows of (#5162).

    Every IPAM dialog draws its custom-field section from the definitions, and
    a role that may write one subnet (a scoped grant) saves ``custom_fields``
    on it with no ``custom_field`` grant, so withholding the definitions only
    hides what the save accepts. A grant scoped to one row counts: the
    definitions are the type's schema, not a row.
    """
    types = [resource_type] if resource_type else sorted(_VALID_RESOURCE_TYPES)
    return [
        rt
        for rt in types
        if rt in _VALID_RESOURCE_TYPES
        and (
            any(_holds(user, a, rt) for a in ("read", "write"))
            or any(_holds(user, "write", w) for w in _ADDRESS_WRITER_TYPES.get(rt, ()))
        )
    ]


# An address is written under a ``write`` grant on its subnet, or on an address
# set covering it (#103), with no ``ip_address`` grant at all (PERMISSIONS.md),
# so those writers' Allocate IP / Edit Address need the address definitions.
_ADDRESS_WRITER_TYPES: dict[str, tuple[str, ...]] = {"ip_address": ("subnet", "address_set")}


def _holds(user: User, action: str, resource_type: str) -> bool:
    """Any grant, scoped or not, that a resource-scoped API token also covers."""
    return has_any_grant_for(user, action, resource_type) and _token_covers_type(
        user, (action,), resource_type
    )


async def _custom_field_gate(
    request: Request,
    current_user: CurrentUser,
    db: DB,
) -> User:
    """``custom_field`` read / write by method, except that the definitions
    list (GET) also admits a caller who may read or write rows of the type it
    asks for (#5162); the handler narrows what it returns to those types.
    Writes still need the type-wide ``custom_field`` grant."""
    action = method_action_for_request(request)
    if user_has_permission(current_user, action, "custom_field"):
        return current_user
    if (
        request.method.upper() == "GET"
        and request.scope["path"].rstrip("/").endswith("/custom-fields")
        and _definition_read_types(current_user, request.query_params.get("resource_type"))
    ):
        return current_user
    await _record_denial(db, current_user, request, action, "custom_field", None)
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail=f"Permission denied: need '{action}' on 'custom_field'",
    )


_custom_field_gate.spatium_requires = ("method", ["custom_field"])  # type: ignore[attr-defined]

router = APIRouter(dependencies=[Depends(_custom_field_gate)])
_VALID_FIELD_TYPES = {"text", "number", "boolean", "date", "select", "multi_select", "url", "email"}


# ── Schemas ────────────────────────────────────────────────────────────────────


class CustomFieldResponse(BaseModel):
    id: str
    resource_type: str
    name: str
    label: str
    field_type: str
    options: list[str] | None
    is_required: bool
    is_searchable: bool
    default_value: str | None
    display_order: int
    description: str

    model_config = {"from_attributes": True}

    @classmethod
    def from_orm(cls, obj: CustomFieldDefinition) -> CustomFieldResponse:
        return cls(
            id=str(obj.id),
            resource_type=obj.resource_type,
            name=obj.name,
            label=obj.label,
            field_type=obj.field_type,
            options=obj.options if isinstance(obj.options, list) else None,
            is_required=obj.is_required,
            is_searchable=obj.is_searchable,
            default_value=obj.default_value,
            display_order=obj.display_order,
            description=obj.description,
        )


# An IP space keeps no custom fields, so a new definition for one would do
# nothing (#5180). ``ip_space`` stays in ``_VALID_RESOURCE_TYPES`` because a
# definition made before the refusal still exists and stays readable and
# deletable; only creating one is refused.
_CREATABLE_RESOURCE_TYPES = _VALID_RESOURCE_TYPES - {"ip_space"}


class CustomFieldCreate(BaseModel):
    resource_type: str
    name: str
    label: str
    field_type: str
    options: list[str] | None = None
    is_required: bool = False
    is_searchable: bool = False
    default_value: str | None = None
    display_order: int = 0
    description: str = ""

    @field_validator("resource_type")
    @classmethod
    def validate_resource_type(cls, v: str) -> str:
        if v == "ip_space":
            raise ValueError(
                "an IP space has no custom fields; define the field for ip_block, "
                "subnet or ip_address"
            )
        if v not in _CREATABLE_RESOURCE_TYPES:
            raise ValueError(
                f"resource_type must be one of: {', '.join(sorted(_CREATABLE_RESOURCE_TYPES))}"
            )
        return v

    @field_validator("field_type")
    @classmethod
    def validate_field_type(cls, v: str) -> str:
        if v not in _VALID_FIELD_TYPES:
            raise ValueError(f"field_type must be one of: {', '.join(sorted(_VALID_FIELD_TYPES))}")
        return v

    @model_validator(mode="after")
    def validate_options(self) -> CustomFieldCreate:
        # A multi_select with no options could never hold a value (#4288).
        if self.field_type == "multi_select" and not [o for o in (self.options or []) if o.strip()]:
            raise ValueError("options must list at least one choice for a multi_select field")
        return self

    @field_validator("name")
    @classmethod
    def validate_name(cls, v: str) -> str:
        import re

        if not re.match(r"^[a-z][a-z0-9_]*$", v):
            raise ValueError(
                "name must be lowercase letters, digits, and underscores, starting with a letter"
            )
        return v


class CustomFieldUpdate(BaseModel):
    label: str | None = None
    options: list[str] | None = None
    is_required: bool | None = None
    is_searchable: bool | None = None
    default_value: str | None = None
    display_order: int | None = None
    description: str | None = None


# ── Audit ──────────────────────────────────────────────────────────────────────


def _snapshot(field: CustomFieldDefinition) -> dict:
    """Audit snapshot of a custom field definition (no secrets live here)."""
    return {
        "resource_type": field.resource_type,
        "name": field.name,
        "label": field.label,
        "field_type": field.field_type,
        "options": field.options if isinstance(field.options, list) else None,
        "is_required": field.is_required,
        "is_searchable": field.is_searchable,
        "default_value": field.default_value,
        "display_order": field.display_order,
        "description": field.description,
    }


def _audit(
    db: DB,
    *,
    user: User,
    action: str,
    field: CustomFieldDefinition,
    old_value: dict | None = None,
    new_value: dict | None = None,
    changed_fields: list[str] | None = None,
) -> None:
    db.add(
        AuditLog(
            user_id=user.id,
            user_display_name=user.display_name,
            auth_source=user.auth_source,
            action=action,
            resource_type="custom_field",
            resource_id=str(field.id),
            resource_display=field.name,
            old_value=old_value,
            new_value=new_value,
            changed_fields=changed_fields,
        )
    )


# ── Endpoints ──────────────────────────────────────────────────────────────────


@router.get("", response_model=list[CustomFieldResponse])
async def list_custom_fields(
    current_user: CurrentUser,
    db: DB,
    resource_type: str | None = None,
) -> list[CustomFieldResponse]:
    stmt = select(CustomFieldDefinition).order_by(
        CustomFieldDefinition.resource_type,
        CustomFieldDefinition.display_order,
        CustomFieldDefinition.name,
    )
    if resource_type:
        stmt = stmt.where(CustomFieldDefinition.resource_type == resource_type)
    if not user_has_permission(current_user, "read", "custom_field"):
        # Admitted by the gate on its IPAM grants alone (#5162): only the
        # types it may read or write rows of.
        stmt = stmt.where(
            CustomFieldDefinition.resource_type.in_(
                _definition_read_types(current_user, resource_type)
            )
        )
    result = await db.execute(stmt)
    fields = result.scalars().all()
    return [CustomFieldResponse.from_orm(f) for f in fields]


@router.post("", response_model=CustomFieldResponse, status_code=status.HTTP_201_CREATED)
async def create_custom_field(
    body: CustomFieldCreate,
    current_user: CurrentUser,
    db: DB,
) -> CustomFieldResponse:
    # Permission check happens at router-level (custom_field write).
    # Check uniqueness
    existing = await db.execute(
        select(CustomFieldDefinition).where(
            CustomFieldDefinition.resource_type == body.resource_type,
            CustomFieldDefinition.name == body.name,
        )
    )
    if existing.scalar_one_or_none() is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"A custom field named '{body.name}' already exists for {body.resource_type}",
        )

    field = CustomFieldDefinition(
        resource_type=body.resource_type,
        name=body.name,
        label=body.label,
        field_type=body.field_type,
        options=body.options,
        is_required=body.is_required,
        is_searchable=body.is_searchable,
        default_value=body.default_value,
        display_order=body.display_order,
        description=body.description,
    )
    db.add(field)
    await db.flush()
    _audit(db, user=current_user, action="create", field=field, new_value=_snapshot(field))
    await db.commit()
    await db.refresh(field)
    logger.info(
        "custom_field_created",
        user=current_user.username,
        id=str(field.id),
        name=field.name,
        resource_type=field.resource_type,
    )
    return CustomFieldResponse.from_orm(field)


@router.get("/{field_id}", response_model=CustomFieldResponse)
async def get_custom_field(
    field_id: uuid.UUID,
    current_user: CurrentUser,
    db: DB,
) -> CustomFieldResponse:
    field = await db.get(CustomFieldDefinition, field_id)
    if field is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Custom field not found")
    return CustomFieldResponse.from_orm(field)


@router.put("/{field_id}", response_model=CustomFieldResponse)
async def update_custom_field(
    field_id: uuid.UUID,
    body: CustomFieldUpdate,
    current_user: CurrentUser,
    db: DB,
) -> CustomFieldResponse:
    # Permission check happens at router-level (custom_field write).
    field = await db.get(CustomFieldDefinition, field_id)
    if field is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Custom field not found")

    if (
        field.field_type == "multi_select"
        and "options" in body.model_fields_set
        and not [o for o in (body.options or []) if o.strip()]
    ):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="options must list at least one choice for a multi_select field",
        )

    old_value = _snapshot(field)
    # #1563 — explicit null clears default_value / options; null for a
    # NOT NULL column is a 422.
    changes = resolve_update_changes(
        body,
        clearable={"default_value", "options"},
        non_nullable={"label", "is_required", "is_searchable", "display_order", "description"},
    )
    for attr, value in changes.items():
        setattr(field, attr, value)

    _audit(
        db,
        user=current_user,
        action="update",
        field=field,
        old_value=old_value,
        new_value=_snapshot(field),
        changed_fields=sorted(changes),
    )
    await db.commit()
    await db.refresh(field)
    logger.info(
        "custom_field_updated", user=current_user.username, id=str(field.id), changes=changes
    )
    return CustomFieldResponse.from_orm(field)


@router.delete("/{field_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_custom_field(
    field_id: uuid.UUID,
    current_user: CurrentUser,
    db: DB,
) -> None:
    # Permission check happens at router-level (custom_field delete).
    field = await db.get(CustomFieldDefinition, field_id)
    if field is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Custom field not found")

    _audit(
        db,
        user=current_user,
        action="delete",
        field=field,
        old_value=_snapshot(field),
    )
    await db.delete(field)
    await db.commit()
    logger.info("custom_field_deleted", user=current_user.username, id=str(field_id))
