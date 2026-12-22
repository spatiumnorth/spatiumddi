"""LoRaWAN registry CRUD — issue #4747 Phase 1.

Endpoints under ``/lorawan``:

* ``/netids`` — NetID list / create / read / patch / delete
* ``/netids/{id}/blocks`` — the DevAddr blocks carved out of one NetID
* ``/blocks/{id}`` — read / patch / delete a single block
* ``/gateways`` — gateway list / create
* ``/gateways/{id}`` — read / patch / delete
* ``/gateways/by-address/{ip_address_id}`` — the gateway anchored to an
  IPAM address, mirroring the BACnet/DICOM IP-detail-modal lookup
* ``/gateways/import/{preview,commit}`` — CSV ingest of an existing
  gateway inventory (``app.services.lorawan.importer``)

Permissions: every endpoint is gated on ``lorawan_gateway`` at the
router level (GET→read, POST/PATCH→write, DELETE→delete; superadmin
always passes) — one resource type spanning all three tables, the same
pattern ``multicast`` and ``av_flow`` use for their own multi-table
registries. Each mutation writes an ``audit_log`` row before commit per
CLAUDE.md non-negotiable #4.

Server-side validation beyond the field bounds mirrored from
``app.models.lorawan``:

* ``gateway_eui`` uniqueness is pre-checked for a friendly 409 naming
  the conflicting gateway, with the resulting ``IntegrityError``
  re-mapped to the same 409 so a lost race doesn't surface as a 500.
* A DevAddr block must fall inside its NetID's own Type-derived prefix
  range (``app.services.lorawan.registry.netid_prefix_range``), and
  must not overlap any other block — both checked
  at write time for an immediate 422/409, in addition to the
  background conformity checks that catch a row that arrived by
  another path (a restore, say).

Zero network I/O: this surface never talks LoRaWAN. No root keys
(AppKey / NwkKey) or session keys are ever accepted here — see the
``app.models.lorawan`` module docstring.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import ColumnElement, Select, func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import DB, CurrentUser
from app.api.token_path_scope import owner_may_know_address
from app.api.v1.ownership._audit import write_audit
from app.core.permissions import require_permission, require_resource_permission
from app.models.auth import User
from app.models.ipam import IPAddress, IPSpace
from app.models.lorawan import (
    LORAWAN_CHANNEL_PLANS,
    LORAWAN_DEFAULT_PORT,
    LORAWAN_DEVADDR_MAX,
    LORAWAN_DEVADDR_MIN,
    LORAWAN_GATEWAY_SOURCES,
    LORAWAN_NETID_MAX,
    LORAWAN_NETID_MIN,
    LoRaWANDevAddrBlock,
    LoRaWANGateway,
    LoRaWANNetID,
)
from app.services.api_token_scopes import read_only_post, token_write
from app.services.ipam.live_address import get_live_address
from app.services.lorawan.importer import (
    MAX_IMPORT_ROWS,
    LoRaWANImportError,
    PlannedRow,
    apply_plan,
    parse_rows,
    plan_import,
)
from app.services.lorawan.registry import (
    GatewayEUIConflict,
    assert_eui_available,
    eui_search_needle,
    find_overlapping_block,
    get_netid_or_none,
    lock_block_writes,
    netid_prefix_range,
    netid_rfu_bits_set,
    netid_type_from_value,
    normalize_eui,
    sync_subnet_id,
)
from app.services.tags import apply_tag_filter

router = APIRouter(
    tags=["lorawan"],
    dependencies=[Depends(require_resource_permission("lorawan_gateway"))],
)

LoRaWANGatewaySource = Literal["manual", "import"]
LoRaWANChannelPlan = Literal[
    "EU868",
    "US915",
    "CN470",
    "AU915",
    "AS923",
    "AS923-1",
    "AS923-2",
    "AS923-3",
    "AS923-4",
    "KR920",
    "IN865",
    "RU864",
    "EU433",
    "other",
]

# ── Schemas ─────────────────────────────────────────────────────────


class LoRaWANNetIDCreate(BaseModel):
    netid_value: int = Field(..., ge=LORAWAN_NETID_MIN, le=LORAWAN_NETID_MAX)
    is_public: bool = False
    name: str = Field(default="", max_length=255)
    notes: str = ""
    tags: dict[str, Any] = Field(default_factory=dict)
    custom_fields: dict[str, Any] = Field(default_factory=dict)


class LoRaWANNetIDUpdate(BaseModel):
    is_public: bool | None = None
    name: str | None = Field(default=None, max_length=255)
    notes: str | None = None
    tags: dict[str, Any] | None = None
    custom_fields: dict[str, Any] | None = None


class LoRaWANNetIDRead(BaseModel):
    id: uuid.UUID
    netid_value: int
    netid_type: int
    is_public: bool
    prefix_start_devaddr: int
    prefix_end_devaddr: int
    name: str
    notes: str
    tags: dict[str, Any]
    custom_fields: dict[str, Any]
    created_at: datetime
    modified_at: datetime


class LoRaWANNetIDListResponse(BaseModel):
    items: list[LoRaWANNetIDRead]
    total: int
    limit: int
    offset: int


class LoRaWANDevAddrBlockCreate(BaseModel):
    start_devaddr: int = Field(..., ge=LORAWAN_DEVADDR_MIN, le=LORAWAN_DEVADDR_MAX)
    end_devaddr: int = Field(..., ge=LORAWAN_DEVADDR_MIN, le=LORAWAN_DEVADDR_MAX)
    name: str = Field(default="", max_length=255)
    notes: str = ""
    tags: dict[str, Any] = Field(default_factory=dict)
    custom_fields: dict[str, Any] = Field(default_factory=dict)

    @field_validator("end_devaddr")
    @classmethod
    def _v_end_after_start(cls, v: int, info: Any) -> int:
        start = info.data.get("start_devaddr")
        if start is not None and v < start:
            raise ValueError("end_devaddr must be >= start_devaddr")
        return v


class LoRaWANDevAddrBlockUpdate(BaseModel):
    start_devaddr: int | None = Field(default=None, ge=LORAWAN_DEVADDR_MIN, le=LORAWAN_DEVADDR_MAX)
    end_devaddr: int | None = Field(default=None, ge=LORAWAN_DEVADDR_MIN, le=LORAWAN_DEVADDR_MAX)
    name: str | None = Field(default=None, max_length=255)
    notes: str | None = None
    tags: dict[str, Any] | None = None
    custom_fields: dict[str, Any] | None = None


class LoRaWANDevAddrBlockRead(BaseModel):
    id: uuid.UUID
    netid_id: uuid.UUID
    start_devaddr: int
    end_devaddr: int
    name: str
    notes: str
    tags: dict[str, Any]
    custom_fields: dict[str, Any]
    created_at: datetime
    modified_at: datetime


class LoRaWANGatewayCreate(BaseModel):
    gateway_eui: str = Field(..., description="EUI-64, with or without ':'/'-' separators.")
    ip_address_id: uuid.UUID | None = None
    name: str = Field(default="", max_length=255)
    vendor: str = Field(default="", max_length=255)
    model_name: str = Field(default="", max_length=255)
    location: str = Field(default="", max_length=255)
    channel_plan: LoRaWANChannelPlan | None = None
    port: int = Field(default=LORAWAN_DEFAULT_PORT, ge=1, le=65535)
    seen_via: LoRaWANGatewaySource = "manual"
    last_seen_at: datetime | None = None
    notes: str = ""
    tags: dict[str, Any] = Field(default_factory=dict)
    custom_fields: dict[str, Any] = Field(default_factory=dict)

    @field_validator("gateway_eui")
    @classmethod
    def _v_eui(cls, v: str) -> str:
        return normalize_eui(v)

    @field_validator("channel_plan")
    @classmethod
    def _v_channel_plan(cls, v: str | None) -> str | None:
        if v is None:
            return None
        if v not in LORAWAN_CHANNEL_PLANS:
            raise ValueError(f"channel_plan must be one of {sorted(LORAWAN_CHANNEL_PLANS)}")
        return v

    @field_validator("seen_via")
    @classmethod
    def _v_seen_via(cls, v: str) -> str:
        if v not in LORAWAN_GATEWAY_SOURCES:
            raise ValueError(f"seen_via must be one of {sorted(LORAWAN_GATEWAY_SOURCES)}")
        return v


class LoRaWANGatewayUpdate(BaseModel):
    gateway_eui: str | None = None
    ip_address_id: uuid.UUID | None = None
    name: str | None = Field(default=None, max_length=255)
    vendor: str | None = Field(default=None, max_length=255)
    model_name: str | None = Field(default=None, max_length=255)
    location: str | None = Field(default=None, max_length=255)
    channel_plan: LoRaWANChannelPlan | None = None
    port: int | None = Field(default=None, ge=1, le=65535)
    seen_via: LoRaWANGatewaySource | None = None
    last_seen_at: datetime | None = None
    notes: str | None = None
    tags: dict[str, Any] | None = None
    custom_fields: dict[str, Any] | None = None

    @field_validator("gateway_eui")
    @classmethod
    def _v_eui(cls, v: str | None) -> str | None:
        if v is None:
            return None
        return normalize_eui(v)

    @field_validator("channel_plan")
    @classmethod
    def _v_channel_plan(cls, v: str | None) -> str | None:
        if v is None:
            return None
        if v not in LORAWAN_CHANNEL_PLANS:
            raise ValueError(f"channel_plan must be one of {sorted(LORAWAN_CHANNEL_PLANS)}")
        return v

    @field_validator("seen_via")
    @classmethod
    def _v_seen_via(cls, v: str | None) -> str | None:
        if v is None:
            return None
        if v not in LORAWAN_GATEWAY_SOURCES:
            raise ValueError(f"seen_via must be one of {sorted(LORAWAN_GATEWAY_SOURCES)}")
        return v


class LoRaWANGatewayRead(BaseModel):
    id: uuid.UUID
    gateway_eui: str
    ip_address_id: uuid.UUID | None
    subnet_id: uuid.UUID | None
    address: str | None = None
    hostname: str | None = None
    name: str
    vendor: str
    model_name: str
    location: str
    channel_plan: str | None
    port: int
    seen_via: str
    last_seen_at: datetime | None
    notes: str
    tags: dict[str, Any]
    custom_fields: dict[str, Any]
    created_at: datetime
    modified_at: datetime


class LoRaWANGatewayListResponse(BaseModel):
    items: list[LoRaWANGatewayRead]
    total: int
    limit: int
    offset: int


class LoRaWANImportColumnMap(BaseModel):
    """Which CSV header feeds which gateway field.

    Mirrors ``app.services.lorawan.importer.IMPORTABLE_FIELDS``. Header
    matching ignores case and separators.
    """

    gateway_eui: str = Field(..., min_length=1, max_length=255)
    address: str | None = Field(default=None, max_length=255)
    name: str | None = Field(default=None, max_length=255)
    vendor: str | None = Field(default=None, max_length=255)
    model_name: str | None = Field(default=None, max_length=255)
    location: str | None = Field(default=None, max_length=255)
    channel_plan: str | None = Field(default=None, max_length=255)
    port: str | None = Field(default=None, max_length=255)
    notes: str | None = Field(default=None, max_length=255)


class LoRaWANImportRequest(BaseModel):
    """The same body for preview and commit."""

    csv_text: str = Field(..., min_length=1)
    column_map: LoRaWANImportColumnMap
    delimiter: Literal[",", ";", "\t", "|"] = ","
    overwrite_existing: bool = Field(
        default=False,
        description=(
            "When false, a registered gateway EUI is skipped. When true, its "
            "mapped and filled fields are overwritten."
        ),
    )
    space_id: uuid.UUID | None = Field(
        default=None, description="Restrict address matching to one IP space."
    )


class LoRaWANImportRow(BaseModel):
    line: int
    gateway_eui: str
    action: Literal["create", "update", "skip", "error"]
    reason: str = ""
    address: str = ""
    ip_address_id: uuid.UUID | None = None
    fields: dict[str, Any] = Field(default_factory=dict)


class LoRaWANImportPreviewResponse(BaseModel):
    rows: list[LoRaWANImportRow]
    create_count: int
    update_count: int
    skip_count: int
    error_count: int
    max_rows: int = MAX_IMPORT_ROWS


class LoRaWANImportCommitResponse(BaseModel):
    rows: list[LoRaWANImportRow]
    created: int
    updated: int
    skipped: int
    errors: int
    gateway_ids: list[uuid.UUID]


# ── Helpers ─────────────────────────────────────────────────────────


def _jsonable(value: Any) -> Any:
    if isinstance(value, uuid.UUID):
        return str(value)
    if isinstance(value, datetime):
        return value.isoformat()
    return value


def _netid_to_read(netid: LoRaWANNetID) -> LoRaWANNetIDRead:
    start, end = netid_prefix_range(netid.netid_value)
    return LoRaWANNetIDRead(
        id=netid.id,
        netid_value=netid.netid_value,
        netid_type=netid.netid_type,
        is_public=netid.is_public,
        prefix_start_devaddr=start,
        prefix_end_devaddr=end,
        name=netid.name,
        notes=netid.notes,
        tags=netid.tags,
        custom_fields=netid.custom_fields,
        created_at=netid.created_at,
        modified_at=netid.modified_at,
    )


def _block_to_read(block: LoRaWANDevAddrBlock) -> LoRaWANDevAddrBlockRead:
    return LoRaWANDevAddrBlockRead(
        id=block.id,
        netid_id=block.netid_id,
        start_devaddr=block.start_devaddr,
        end_devaddr=block.end_devaddr,
        name=block.name,
        notes=block.notes,
        tags=block.tags,
        custom_fields=block.custom_fields,
        created_at=block.created_at,
        modified_at=block.modified_at,
    )


def _gateway_to_read(gateway: LoRaWANGateway, ip: IPAddress | None) -> LoRaWANGatewayRead:
    return LoRaWANGatewayRead(
        id=gateway.id,
        gateway_eui=gateway.gateway_eui,
        ip_address_id=gateway.ip_address_id,
        subnet_id=gateway.subnet_id,
        address=str(ip.address) if ip is not None else None,
        hostname=ip.hostname if ip is not None else None,
        name=gateway.name,
        vendor=gateway.vendor,
        model_name=gateway.model_name,
        location=gateway.location,
        channel_plan=gateway.channel_plan,
        port=gateway.port,
        seen_via=gateway.seen_via,
        last_seen_at=gateway.last_seen_at,
        notes=gateway.notes,
        tags=gateway.tags,
        custom_fields=gateway.custom_fields,
        created_at=gateway.created_at,
        modified_at=gateway.modified_at,
    )


async def _get_netid(db: AsyncSession, netid_id: uuid.UUID) -> LoRaWANNetID:
    row = await get_netid_or_none(db, netid_id)
    if row is None:
        raise HTTPException(status_code=404, detail="LoRaWAN NetID not found")
    return row


async def _get_block(db: AsyncSession, block_id: uuid.UUID) -> LoRaWANDevAddrBlock:
    row = await db.get(LoRaWANDevAddrBlock, block_id)
    if row is None:
        raise HTTPException(status_code=404, detail="LoRaWAN DevAddr block not found")
    return row


async def _get_gateway(db: AsyncSession, gateway_id: uuid.UUID) -> LoRaWANGateway:
    row = await db.get(LoRaWANGateway, gateway_id)
    if row is None:
        raise HTTPException(status_code=404, detail="LoRaWAN gateway not found")
    return row


def _assert_block_in_prefix(netid: LoRaWANNetID, start: int, end: int) -> None:
    prefix_start, prefix_end = netid_prefix_range(netid.netid_value)
    if start < prefix_start or end > prefix_end:
        raise HTTPException(
            status_code=422,
            detail=(
                f"DevAddr range {start:#010x}-{end:#010x} falls outside NetID "
                f"{netid.netid_value:#08x} (Type {netid.netid_type})'s own range "
                f"{prefix_start:#010x}-{prefix_end:#010x}"
            ),
        )


async def _assert_no_block_overlap(
    db: AsyncSession,
    start: int,
    end: int,
    *,
    exclude_id: uuid.UUID | None = None,
) -> None:
    conflict = await find_overlapping_block(db, start, end, exclude_id=exclude_id)
    if conflict is not None:
        raise HTTPException(
            status_code=409,
            detail=(
                f"DevAddr range {start:#010x}-{end:#010x} overlaps existing block "
                f"{conflict.start_devaddr:#010x}-{conflict.end_devaddr:#010x} "
                f"({conflict.name or conflict.id})"
            ),
        )


def _eui_conflict(exc: GatewayEUIConflict) -> HTTPException:
    return HTTPException(
        status_code=409,
        detail=str(exc),
        headers={"X-Conflicting-Gateway-Id": str(exc.existing_id)},
    )


# ── NetID endpoints ─────────────────────────────────────────────────


@router.get("/netids", response_model=LoRaWANNetIDListResponse)
async def list_netids(
    db: DB,
    _: CurrentUser,
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    tag: list[str] = Query(default_factory=list),
) -> LoRaWANNetIDListResponse:
    count_stmt = apply_tag_filter(select(func.count(LoRaWANNetID.id)), LoRaWANNetID.tags, tag)
    total = (await db.execute(count_stmt)).scalar_one()

    stmt = apply_tag_filter(select(LoRaWANNetID), LoRaWANNetID.tags, tag)
    rows = (
        (
            await db.execute(
                stmt.order_by(LoRaWANNetID.netid_value.asc(), LoRaWANNetID.id)
                .limit(limit)
                .offset(offset)
            )
        )
        .scalars()
        .all()
    )
    return LoRaWANNetIDListResponse(
        items=[_netid_to_read(row) for row in rows], total=int(total), limit=limit, offset=offset
    )


@token_write("Registers a NetID in the LoRaWAN registry")
@router.post("/netids", response_model=LoRaWANNetIDRead, status_code=status.HTTP_201_CREATED)
async def create_netid(body: LoRaWANNetIDCreate, db: DB, user: CurrentUser) -> LoRaWANNetIDRead:
    if netid_rfu_bits_set(body.netid_value):
        raise HTTPException(
            status_code=422,
            detail=(
                f"NetID {body.netid_value:#08x} sets reserved (RFU) bits between its Type and "
                "ID field; they must be zero (TS002 section 14, Table 1)"
            ),
        )
    existing = (
        await db.execute(
            select(LoRaWANNetID.id).where(LoRaWANNetID.netid_value == body.netid_value)
        )
    ).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(
            status_code=409,
            detail=f"NetID {body.netid_value:#08x} is already registered",
        )
    row = LoRaWANNetID(
        netid_value=body.netid_value,
        netid_type=netid_type_from_value(body.netid_value),
        is_public=body.is_public,
        name=body.name,
        notes=body.notes,
        tags=body.tags or {},
        custom_fields=body.custom_fields or {},
    )
    db.add(row)
    try:
        await db.flush()
    except IntegrityError as exc:
        await db.rollback()
        raise HTTPException(
            status_code=409, detail=f"NetID {body.netid_value:#08x} is already registered"
        ) from exc

    write_audit(
        db,
        user=user,
        action="create",
        resource_type="lorawan_gateway",
        resource_id=str(row.id),
        resource_display=row.name or f"NetID {row.netid_value:#08x}",
        new_value=body.model_dump(mode="json"),
    )
    await db.commit()
    await db.refresh(row)
    return _netid_to_read(row)


@router.get("/netids/{netid_id:uuid}", response_model=LoRaWANNetIDRead)
async def get_netid(netid_id: uuid.UUID, db: DB, _: CurrentUser) -> LoRaWANNetIDRead:
    return _netid_to_read(await _get_netid(db, netid_id))


@router.patch("/netids/{netid_id:uuid}", response_model=LoRaWANNetIDRead)
async def update_netid(
    netid_id: uuid.UUID, body: LoRaWANNetIDUpdate, db: DB, user: CurrentUser
) -> LoRaWANNetIDRead:
    row = await _get_netid(db, netid_id)
    changes = body.model_dump(exclude_unset=True)
    if not changes:
        return _netid_to_read(row)
    old_value = {key: _jsonable(getattr(row, key)) for key in changes}
    for key, value in changes.items():
        setattr(row, key, value)
    await db.flush()
    write_audit(
        db,
        user=user,
        action="update",
        resource_type="lorawan_gateway",
        resource_id=str(row.id),
        resource_display=row.name or f"NetID {row.netid_value:#08x}",
        changed_fields=list(changes.keys()),
        old_value=old_value,
        new_value=body.model_dump(mode="json", exclude_unset=True),
    )
    await db.commit()
    await db.refresh(row)
    return _netid_to_read(row)


@router.delete("/netids/{netid_id:uuid}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_netid(netid_id: uuid.UUID, db: DB, user: CurrentUser) -> None:
    """Delete a NetID. Cascades to its DevAddr blocks (``ON DELETE CASCADE``)."""
    row = await _get_netid(db, netid_id)
    write_audit(
        db,
        user=user,
        action="delete",
        resource_type="lorawan_gateway",
        resource_id=str(row.id),
        resource_display=row.name or f"NetID {row.netid_value:#08x}",
        old_value={"netid_value": row.netid_value, "netid_type": row.netid_type},
    )
    await db.delete(row)
    await db.commit()


# ── DevAddr block endpoints ─────────────────────────────────────────


@router.get("/netids/{netid_id:uuid}/blocks", response_model=list[LoRaWANDevAddrBlockRead])
async def list_blocks(netid_id: uuid.UUID, db: DB, _: CurrentUser) -> list[LoRaWANDevAddrBlockRead]:
    await _get_netid(db, netid_id)
    rows = (
        (
            await db.execute(
                select(LoRaWANDevAddrBlock)
                .where(LoRaWANDevAddrBlock.netid_id == netid_id)
                .order_by(LoRaWANDevAddrBlock.start_devaddr.asc())
            )
        )
        .scalars()
        .all()
    )
    return [_block_to_read(row) for row in rows]


@token_write("Registers a DevAddr block under a NetID")
@router.post(
    "/netids/{netid_id:uuid}/blocks",
    response_model=LoRaWANDevAddrBlockRead,
    status_code=status.HTTP_201_CREATED,
)
async def create_block(
    netid_id: uuid.UUID, body: LoRaWANDevAddrBlockCreate, db: DB, user: CurrentUser
) -> LoRaWANDevAddrBlockRead:
    netid = await _get_netid(db, netid_id)
    _assert_block_in_prefix(netid, body.start_devaddr, body.end_devaddr)
    await lock_block_writes(db)
    await _assert_no_block_overlap(db, body.start_devaddr, body.end_devaddr)

    row = LoRaWANDevAddrBlock(
        netid_id=netid_id,
        start_devaddr=body.start_devaddr,
        end_devaddr=body.end_devaddr,
        name=body.name,
        notes=body.notes,
        tags=body.tags or {},
        custom_fields=body.custom_fields or {},
    )
    db.add(row)
    await db.flush()
    write_audit(
        db,
        user=user,
        action="create",
        resource_type="lorawan_gateway",
        resource_id=str(row.id),
        resource_display=row.name or f"{row.start_devaddr:#010x}-{row.end_devaddr:#010x}",
        new_value=body.model_dump(mode="json"),
    )
    await db.commit()
    await db.refresh(row)
    return _block_to_read(row)


@router.get("/blocks/{block_id:uuid}", response_model=LoRaWANDevAddrBlockRead)
async def get_block(block_id: uuid.UUID, db: DB, _: CurrentUser) -> LoRaWANDevAddrBlockRead:
    return _block_to_read(await _get_block(db, block_id))


@router.patch("/blocks/{block_id:uuid}", response_model=LoRaWANDevAddrBlockRead)
async def update_block(
    block_id: uuid.UUID, body: LoRaWANDevAddrBlockUpdate, db: DB, user: CurrentUser
) -> LoRaWANDevAddrBlockRead:
    row = await _get_block(db, block_id)
    changes = body.model_dump(exclude_unset=True)
    if not changes:
        return _block_to_read(row)
    old_value = {key: _jsonable(getattr(row, key)) for key in changes}

    new_start = changes.get("start_devaddr", row.start_devaddr)
    new_end = changes.get("end_devaddr", row.end_devaddr)
    if new_end < new_start:
        raise HTTPException(status_code=422, detail="end_devaddr must be >= start_devaddr")
    if "start_devaddr" in changes or "end_devaddr" in changes:
        netid = await _get_netid(db, row.netid_id)
        _assert_block_in_prefix(netid, new_start, new_end)
        await lock_block_writes(db)
        await _assert_no_block_overlap(db, new_start, new_end, exclude_id=row.id)

    for key, value in changes.items():
        setattr(row, key, value)
    await db.flush()
    write_audit(
        db,
        user=user,
        action="update",
        resource_type="lorawan_gateway",
        resource_id=str(row.id),
        resource_display=row.name or f"{row.start_devaddr:#010x}-{row.end_devaddr:#010x}",
        changed_fields=list(changes.keys()),
        old_value=old_value,
        new_value=body.model_dump(mode="json", exclude_unset=True),
    )
    await db.commit()
    await db.refresh(row)
    return _block_to_read(row)


@router.delete("/blocks/{block_id:uuid}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_block(block_id: uuid.UUID, db: DB, user: CurrentUser) -> None:
    row = await _get_block(db, block_id)
    write_audit(
        db,
        user=user,
        action="delete",
        resource_type="lorawan_gateway",
        resource_id=str(row.id),
        resource_display=row.name or f"{row.start_devaddr:#010x}-{row.end_devaddr:#010x}",
        old_value={"netid_id": str(row.netid_id), "start_devaddr": row.start_devaddr},
    )
    await db.delete(row)
    await db.commit()


# ── Gateway endpoints ───────────────────────────────────────────────


def _apply_gateway_filters(
    stmt: Select[Any],
    *,
    tag: list[str],
    subnet_id: uuid.UUID | None,
    channel_plan: str | None,
    q: str | None,
) -> Select[Any]:
    stmt = apply_tag_filter(stmt, LoRaWANGateway.tags, tag)
    if subnet_id is not None:
        stmt = stmt.where(LoRaWANGateway.subnet_id == subnet_id)
    if channel_plan is not None:
        stmt = stmt.where(LoRaWANGateway.channel_plan == channel_plan)
    if q:
        needle = f"%{q.strip()}%"
        clauses: list[ColumnElement[bool]] = [
            LoRaWANGateway.name.ilike(needle),
            LoRaWANGateway.vendor.ilike(needle),
            LoRaWANGateway.model_name.ilike(needle),
            LoRaWANGateway.gateway_eui.ilike(needle),
        ]
        # The EUI is stored bare, but is printed with separators.
        if eui := eui_search_needle(q):
            clauses.append(LoRaWANGateway.gateway_eui.contains(eui))
        stmt = stmt.where(or_(*clauses))
    return stmt


@router.get("/gateways", response_model=LoRaWANGatewayListResponse)
async def list_gateways(
    db: DB,
    _: CurrentUser,
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    subnet_id: uuid.UUID | None = Query(default=None),
    channel_plan: LoRaWANChannelPlan | None = Query(default=None),
    tag: list[str] = Query(default_factory=list),
    q: str | None = Query(default=None, description="Substring on name / vendor / model / EUI."),
) -> LoRaWANGatewayListResponse:
    count_stmt = _apply_gateway_filters(
        select(func.count(LoRaWANGateway.id)),
        tag=tag,
        subnet_id=subnet_id,
        channel_plan=channel_plan,
        q=q,
    )
    total = (await db.execute(count_stmt)).scalar_one()

    stmt = _apply_gateway_filters(
        select(LoRaWANGateway, IPAddress).outerjoin(
            IPAddress, IPAddress.id == LoRaWANGateway.ip_address_id
        ),
        tag=tag,
        subnet_id=subnet_id,
        channel_plan=channel_plan,
        q=q,
    )
    rows = (
        await db.execute(
            stmt.order_by(LoRaWANGateway.name.asc(), LoRaWANGateway.id).limit(limit).offset(offset)
        )
    ).all()
    return LoRaWANGatewayListResponse(
        items=[_gateway_to_read(gw, ip) for gw, ip in rows],
        total=int(total),
        limit=limit,
        offset=offset,
    )


@token_write("Registers a LoRaWAN gateway")
@router.post("/gateways", response_model=LoRaWANGatewayRead, status_code=status.HTTP_201_CREATED)
async def create_gateway(
    body: LoRaWANGatewayCreate, db: DB, user: CurrentUser
) -> LoRaWANGatewayRead:
    ip: IPAddress | None = None
    if body.ip_address_id is not None:
        ip = await get_live_address(db, body.ip_address_id)
        if ip is None:
            raise HTTPException(status_code=422, detail="ip_address_id not found")

    try:
        await assert_eui_available(db, body.gateway_eui)
    except GatewayEUIConflict as exc:
        raise _eui_conflict(exc) from exc

    row = LoRaWANGateway(
        gateway_eui=body.gateway_eui,
        ip_address_id=body.ip_address_id,
        name=body.name,
        vendor=body.vendor,
        model_name=body.model_name,
        location=body.location,
        channel_plan=body.channel_plan,
        port=body.port,
        seen_via=body.seen_via,
        last_seen_at=body.last_seen_at,
        notes=body.notes,
        tags=body.tags or {},
        custom_fields=body.custom_fields or {},
    )
    await sync_subnet_id(db, row)
    db.add(row)
    try:
        await db.flush()
    except IntegrityError as exc:
        await db.rollback()
        raise HTTPException(
            status_code=409,
            detail=f"LoRaWAN gateway EUI {body.gateway_eui} is already registered",
        ) from exc

    write_audit(
        db,
        user=user,
        action="create",
        resource_type="lorawan_gateway",
        resource_id=str(row.id),
        resource_display=row.name or row.gateway_eui,
        new_value=body.model_dump(mode="json"),
    )
    await db.commit()
    await db.refresh(row)
    return _gateway_to_read(row, ip)


@router.get("/gateways/{gateway_id:uuid}", response_model=LoRaWANGatewayRead)
async def get_gateway(gateway_id: uuid.UUID, db: DB, _: CurrentUser) -> LoRaWANGatewayRead:
    row = await _get_gateway(db, gateway_id)
    ip = await db.get(IPAddress, row.ip_address_id) if row.ip_address_id else None
    return _gateway_to_read(row, ip)


@router.patch("/gateways/{gateway_id:uuid}", response_model=LoRaWANGatewayRead)
async def update_gateway(
    gateway_id: uuid.UUID, body: LoRaWANGatewayUpdate, db: DB, user: CurrentUser
) -> LoRaWANGatewayRead:
    row = await _get_gateway(db, gateway_id)
    changes = body.model_dump(exclude_unset=True)
    if not changes:
        ip = await db.get(IPAddress, row.ip_address_id) if row.ip_address_id else None
        return _gateway_to_read(row, ip)

    old_value = {key: _jsonable(getattr(row, key)) for key in changes}

    if "gateway_eui" in changes and changes["gateway_eui"] != row.gateway_eui:
        try:
            await assert_eui_available(db, changes["gateway_eui"], exclude_id=row.id)
        except GatewayEUIConflict as exc:
            raise _eui_conflict(exc) from exc

    ip: IPAddress | None = None
    reparented = False
    if "ip_address_id" in changes and changes["ip_address_id"] != row.ip_address_id:
        if changes["ip_address_id"] is not None:
            ip = await get_live_address(db, changes["ip_address_id"])
            if ip is None:
                raise HTTPException(status_code=422, detail="ip_address_id not found")
        reparented = True

    for key, value in changes.items():
        setattr(row, key, value)

    if reparented:
        await sync_subnet_id(db, row)
    if ip is None and row.ip_address_id is not None:
        ip = await db.get(IPAddress, row.ip_address_id)

    try:
        await db.flush()
    except IntegrityError as exc:
        await db.rollback()
        raise HTTPException(
            status_code=409,
            detail=f"LoRaWAN gateway EUI {row.gateway_eui} is already registered",
        ) from exc

    write_audit(
        db,
        user=user,
        action="update",
        resource_type="lorawan_gateway",
        resource_id=str(row.id),
        resource_display=row.name or row.gateway_eui,
        changed_fields=list(changes.keys()),
        old_value=old_value,
        new_value=body.model_dump(mode="json", exclude_unset=True),
    )
    await db.commit()
    await db.refresh(row)
    return _gateway_to_read(row, ip)


@router.delete("/gateways/{gateway_id:uuid}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_gateway(gateway_id: uuid.UUID, db: DB, user: CurrentUser) -> None:
    row = await _get_gateway(db, gateway_id)
    write_audit(
        db,
        user=user,
        action="delete",
        resource_type="lorawan_gateway",
        resource_id=str(row.id),
        resource_display=row.name or row.gateway_eui,
        old_value={
            "gateway_eui": row.gateway_eui,
            "ip_address_id": str(row.ip_address_id) if row.ip_address_id else None,
        },
    )
    await db.delete(row)
    await db.commit()


@router.get("/gateways/by-address/{ip_address_id:uuid}", response_model=LoRaWANGatewayRead)
async def get_gateway_by_address(
    ip_address_id: uuid.UUID, db: DB, _: CurrentUser
) -> LoRaWANGatewayRead:
    """The gateway anchored to an IPAM address, or 404.

    Drives the IP-detail modal's LoRaWAN section, which treats the 404
    as "not a LoRaWAN gateway" and renders nothing — mirrors
    ``app.api.v1.bacnet.router.get_device_by_address`` /
    ``app.api.v1.dicom.router``'s equivalent lookups.
    """
    ip = await get_live_address(db, ip_address_id)
    if ip is None:
        raise HTTPException(
            status_code=404, detail="No LoRaWAN gateway recorded for this IP address"
        )
    gateway = (
        (
            await db.execute(
                select(LoRaWANGateway).where(LoRaWANGateway.ip_address_id == ip_address_id).limit(1)
            )
        )
        .scalars()
        .first()
    )
    if gateway is None:
        raise HTTPException(
            status_code=404, detail="No LoRaWAN gateway recorded for this IP address"
        )
    return _gateway_to_read(gateway, ip)


# ── CSV import ──────────────────────────────────────────────────────


async def _build_plan(db: AsyncSession, user: User, body: LoRaWANImportRequest) -> list[PlannedRow]:
    if body.space_id is not None and (await db.get(IPSpace, body.space_id)) is None:
        raise HTTPException(status_code=422, detail="space_id not found")
    try:
        parsed = parse_rows(
            body.csv_text,
            column_map=body.column_map.model_dump(exclude_none=True),
            delimiter=body.delimiter,
        )
    except LoRaWANImportError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return await plan_import(
        db,
        parsed,
        may_see=lambda row: owner_may_know_address(user, row),
        overwrite_existing=body.overwrite_existing,
        space_id=body.space_id,
    )


def _rows_out(plan: list[PlannedRow]) -> list[LoRaWANImportRow]:
    return [LoRaWANImportRow.model_validate(row, from_attributes=True) for row in plan]


@router.post(
    "/gateways/import/preview",
    response_model=LoRaWANImportPreviewResponse,
    # ``@read_only_post`` relaxes the router gate to ``read``; an import
    # preview still needs what the commit needs (#3302).
    dependencies=[Depends(require_permission("write", "lorawan_gateway"))],
)
@read_only_post
async def import_preview(
    body: LoRaWANImportRequest, db: DB, user: CurrentUser
) -> LoRaWANImportPreviewResponse:
    """Parse and plan the CSV without writing anything."""
    plan = await _build_plan(db, user, body)
    return LoRaWANImportPreviewResponse(
        rows=_rows_out(plan),
        create_count=sum(1 for r in plan if r.action == "create"),
        update_count=sum(1 for r in plan if r.action == "update"),
        skip_count=sum(1 for r in plan if r.action == "skip"),
        error_count=sum(1 for r in plan if r.action == "error"),
    )


@token_write("Imports LoRaWAN gateways from CSV")
@router.post(
    "/gateways/import/commit",
    response_model=LoRaWANImportCommitResponse,
    status_code=status.HTTP_201_CREATED,
)
async def import_commit(
    body: LoRaWANImportRequest, db: DB, user: CurrentUser
) -> LoRaWANImportCommitResponse:
    """Apply the import. Valid rows land in one transaction; bad rows are reported."""
    plan = await _build_plan(db, user, body)
    try:
        outcome = await apply_plan(db, plan, user=user)
        await db.commit()
    except IntegrityError as exc:
        await db.rollback()
        raise HTTPException(
            status_code=409,
            detail="The registry changed while importing; preview the file again",
        ) from exc
    return LoRaWANImportCommitResponse(
        rows=_rows_out(plan),
        created=outcome.created,
        updated=outcome.updated,
        skipped=outcome.skipped,
        errors=outcome.errors,
        gateway_ids=outcome.gateway_ids,
    )
