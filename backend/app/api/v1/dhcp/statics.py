"""DHCP static assignment CRUD + conflict detection."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import select

from app.api.deps import DB, CurrentUser
from app.api.v1.dhcp._audit import write_audit
from app.api.v1.dhcp._mac import canonicalize_mac
from app.api.v1.dhcp.scopes import validate_dhcp_options
from app.core.agent_wake import collect_wake, dhcp_group_channel
from app.core.dns_names import hostname_text, same_dns_name, validate_optional_hostname
from app.core.json_equality import json_equal
from app.core.permissions import (
    require_resource_permission,
    type_level_allows,
    user_has_permission,
)
from app.core.update_nulls import (
    audit_deleted_row,
    audit_diff,
    resolve_update_changes,
    snapshot,
)
from app.models.audit import AuditLog
from app.models.dhcp import DHCPScope, DHCPStaticAssignment
from app.models.ipam import Subnet
from app.services.dhcp.normalize import canonical_duid, norm_duid, norm_ip, norm_mac
from app.services.dhcp.option_validation import normalize_options
from app.services.dhcp.static_conflicts import check_static_conflicts as _conflict_check
from app.services.dhcp.static_conflicts import resolve_static_identity, static_takeover_warnings
from app.services.dhcp.static_ipam import (
    detach_ipam_for_static,
    hold_scope_for_reservation,
    lock_reservation_rows,
    publish_handover_ddns,
    settle_moved_reservation,
    static_aliases,
    static_hostname_cname_error,
    static_hostname_taken_warnings,
    static_hostname_zone_error,
    upsert_ipam_for_static,
)
from app.services.dhcp.sync_notes import requested_labels, requested_of_new
from app.services.dhcp.windows_writethrough import push_static_change
from app.services.lock_order import lock_reservation_gate
from app.services.tags import apply_tag_filter

router = APIRouter(
    tags=["dhcp"], dependencies=[Depends(require_resource_permission("dhcp_static"))]
)


def _validate_optional_hostname(v: str | None) -> str | None:
    """Reservation hostname is optional; validate the RFC 1123 form when set.

    Operator-entered (not client-supplied), so a malformed value is rejected
    rather than sanitized (issue #597). ``None`` passes through; a blank or
    whitespace-only value becomes ``""`` (no hostname) rather than being kept
    verbatim, where the IPAM mirror would publish it as a record owner.
    """
    return validate_optional_hostname(v, preserve_case=True)


def _validate_duid(v: str | None) -> str | None:
    """Canonical colon-hex DUID, or ``None`` for blank / not sent (#3900).

    RFC 8415 §11.1 bounds it to 3-130 octets (a 2-octet type plus up to 128);
    the stored form is what Kea reports on a lease, so a reservation and the
    lease it matches compare equal.
    """
    if v is None or not v.strip():
        return None
    return canonical_duid(v)


def _no_scope_move(v: uuid.UUID | None) -> uuid.UUID | None:
    """Reject a body-supplied ``scope_id`` on reservation create/update (#619).

    A reservation belongs to its scope — uniqueness is keyed on it and Kea renders
    the reservation nested inside that scope's ``subnet4`` stanza, so there is no
    renderable form of a relocated row. On create the scope comes from the path;
    on update it cannot change at all. Either way, a value here means the caller
    expects something we will not do, so say so instead of silently ignoring it.
    """
    if v is not None:
        raise ValueError(
            "scope_id cannot be set from the request body. A reservation belongs to "
            "its scope; to move one, delete it and re-create it under the target scope."
        )
    return v


class StaticCreate(BaseModel):
    ip_address: str
    # A MAC is required on an IPv4 scope; a DHCPv6 reservation needs a DUID or
    # a MAC (#3900) — ``resolve_static_identity`` enforces it against the scope.
    mac_address: str | None = None
    hostname: str = ""
    description: str = ""
    client_id: str | None = None
    # DHCPv6 DUID (issues #368, #3900) — on a v6 scope the reservation is keyed
    # on this instead of the MAC, which may then be left out.
    duid: str | None = None
    options_override: dict[str, Any] | None = None
    ip_address_id: uuid.UUID | None = None
    tags: dict[str, Any] = Field(default_factory=dict)
    # #6229 — reserve the hostname although another address already answers for
    # it (round robin on purpose). Not stored.
    force: bool = False

    # #6488 / #6489: take the address although it is the subnet's gateway or
    # IPAM holds it for another host. Not stored.
    force: bool = False

    # Declared only so a body ``scope_id`` is REJECTED rather than silently
    # dropped (#619) — it is a path parameter here, and Pydantic's default
    # ``extra="ignore"`` would swallow it with a 200 and no effect. Blanket
    # ``extra="forbid"`` would do that too, but it would also 422 the common
    # GET → edit → PUT round-trip (StaticResponse carries ``id`` /
    # ``created_at`` / ``modified_at``), so reject the one field that means
    # something and keep ignoring the server-owned ones.
    scope_id: uuid.UUID | None = None

    _reject_scope_id = field_validator("scope_id")(_no_scope_move)

    @field_validator("hostname")
    @classmethod
    def _hostname(cls, v: str) -> str:
        return _validate_optional_hostname(v) or ""

    _duid = field_validator("duid")(_validate_duid)

    @field_validator("mac_address")
    @classmethod
    def _mac(cls, v: str | None) -> str | None:
        if v is None or not v.strip():
            return None
        # The column is MACADDR and ``_conflict_check`` compares against it, so
        # an unvalidated value reached Postgres as a cast failure and surfaced
        # to the operator as a 500 "Internal Server Error" in the reservation
        # form — for a typo. Same canonicalization the MAC-blocklist endpoint
        # has always applied, so ``AA-BB-CC-DD-EE-01`` is accepted and stored
        # as ``aa:bb:cc:dd:ee:01``.
        return canonicalize_mac(v)


class StaticUpdate(BaseModel):
    ip_address: str | None = None
    mac_address: str | None = None
    hostname: str | None = None
    description: str | None = None
    client_id: str | None = None
    duid: str | None = None
    options_override: dict[str, Any] | None = None
    ip_address_id: uuid.UUID | None = None
    tags: dict[str, Any] | None = None
    # #6229 / #6488 / #6489: as on create, for a new name or a move. Not stored.
    force: bool = False

    # A reservation cannot be re-pointed at another scope: the scope is part of
    # its identity (uniqueness is keyed on it, and Kea renders the reservation
    # nested inside the scope's ``subnet4`` stanza), so there is no renderable
    # form of a relocated row. Declared here purely to REJECT it — sending one
    # used to be a silent 200-no-op (#619). See the note on StaticCreate for why
    # this is a field validator and not ``extra="forbid"``.
    scope_id: uuid.UUID | None = None

    _reject_scope_id = field_validator("scope_id")(_no_scope_move)

    @field_validator("hostname")
    @classmethod
    def _hostname(cls, v: str | None) -> str | None:
        return _validate_optional_hostname(v)

    _duid = field_validator("duid")(_validate_duid)

    @field_validator("mac_address")
    @classmethod
    def _mac(cls, v: str | None) -> str | None:
        # ``None`` means "not being changed" (or, sent explicitly, cleared —
        # allowed only when the reservation keeps a DUID, #3900).
        return canonicalize_mac(v) if v else None


class StaticResponse(BaseModel):
    id: uuid.UUID
    scope_id: uuid.UUID
    ip_address: str
    mac_address: str | None = None
    hostname: str
    description: str
    client_id: str | None
    duid: str | None = None
    options_override: dict[str, Any] | None
    ip_address_id: uuid.UUID | None
    tags: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime
    modified_at: datetime
    # On a create / update: what the save changed on the reservation's IPAM
    # address that the caller did not ask to change (#6120).
    warnings: list[str] = Field(default_factory=list)

    model_config = {"from_attributes": True}

    @field_validator("ip_address", "mac_address", mode="before")
    @classmethod
    def _inet_mac_to_str(cls, v: Any) -> Any:
        return str(v) if v is not None else v


def _comparable(field: str, v: Any) -> Any:
    """The form of a static's field that a no-op update is detected in (#3076).

    Spellings of one value compare equal: a MAC in any case or separator, an
    address in any IP notation (the column is INET, so it reads back as an
    ``ipaddress`` object), a hostname with or without its root dot,
    a DUID with or without separators, and ``None`` / ``""`` for the optional
    text fields. A hostname's capitals are part of the value: it is stored as
    typed (#5335), so a new case is a change (#6423).
    """
    if v is None or (isinstance(v, str) and v.strip() == ""):
        return None
    if isinstance(v, (dict, list)):
        return v
    text = str(v).strip()
    if field == "mac_address":
        return norm_mac(text)
    if field == "ip_address":
        return norm_ip(text.split("/", 1)[0])
    if field == "duid":
        return norm_duid(text)
    if field == "hostname":
        return hostname_text(text)
    return text


def _same_value(field: str, current: Any, sent: Any) -> bool:
    """True when ``sent`` is the stored ``current`` value, however spelled."""
    return json_equal(_comparable(field, current), _comparable(field, sent))


async def _confirm_reservation(
    db: DB,
    scope: DHCPScope,
    ip: str,
    mac: str | None,
    duid: str | None,
    hostname: str | None,
    *,
    user: CurrentUser,
    static_id: uuid.UUID | None = None,
    takeover: bool = True,
) -> None:
    """The address form's "save anyway" 409 for a reservation: taking the gateway
    or another host's address (#6488, #6489), and a name already in use (#6229).

    One answer carries both, because the ``force`` that follows skips both.
    ``takeover`` is False for an edit that leaves the address alone.
    """
    warnings: list[dict[str, Any]] = []
    if takeover:
        warnings += await static_takeover_warnings(
            db, scope, ip, mac, duid, hostname, user=user, static_id=static_id
        )
    warnings += await static_hostname_taken_warnings(
        db, scope, hostname, ip, user=user, static_id=static_id
    )
    if warnings:
        raise HTTPException(
            status_code=409, detail={"warnings": warnings, "requires_confirmation": True}
        )


@router.get("/scopes/{scope_id}/statics", response_model=list[StaticResponse])
async def list_statics(
    scope_id: uuid.UUID,
    db: DB,
    _: CurrentUser,
    tag: list[str] = Query(default_factory=list),
) -> list[DHCPStaticAssignment]:
    stmt = select(DHCPStaticAssignment).where(DHCPStaticAssignment.scope_id == scope_id)
    stmt = apply_tag_filter(stmt, DHCPStaticAssignment.tags, tag)
    res = await db.execute(stmt)
    return list(res.scalars().all())


async def _recount_subnet(db: DB, subnet_id: uuid.UUID) -> None:
    """Refresh the cached allocated counts a static's IPAM mirror changed.

    The mirror row counts toward the subnet's ``allocated_ips`` and its
    block's rollup; without this they stay stale until the hourly recount
    (#2533). Flush first so the counts see the mirror write, and again
    before the block sums the subnet's new count.
    """
    from app.api.v1.ipam.router import (  # noqa: PLC0415
        _update_block_utilization,
        _update_utilization,
    )

    await db.flush()
    await _update_utilization(db, subnet_id)
    await db.flush()
    subnet = await db.get(Subnet, subnet_id)
    if subnet is not None:
        await _update_block_utilization(db, subnet.block_id)


@router.post(
    "/scopes/{scope_id}/statics",
    response_model=StaticResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_static(
    scope_id: uuid.UUID, body: StaticCreate, db: DB, user: CurrentUser
) -> DHCPStaticAssignment:
    scope = await db.get(DHCPScope, scope_id)
    if scope is None:
        raise HTTPException(status_code=404, detail="Scope not found")
    if body.options_override:
        body.options_override = normalize_options(body.options_override)
        await validate_dhcp_options(
            db,
            body.options_override,
            group_id=None,  # rendered by Kea / FortiGate only (#1296)
            address_family=scope.address_family or "ipv4",
        )
    body.mac_address, body.duid = resolve_static_identity(scope, body.mac_address, body.duid)
    await _conflict_check(db, scope, body.ip_address, body.mac_address, duid=body.duid)
    # #5258 — the zone rules Allocate IP applies; the mirror's publish would
    # otherwise skip the name with no word.
    name_err = await static_hostname_zone_error(
        db, scope, body.hostname, body.ip_address, user=user
    )
    if name_err is not None:
        raise HTTPException(status_code=422, detail=name_err)
    cname_err = await static_hostname_cname_error(
        db, scope, body.hostname, body.ip_address, user=user
    )
    if cname_err is not None:
        raise HTTPException(status_code=409, detail=cname_err)
    if not body.force:
        await _confirm_reservation(
            db, scope, body.ip_address, body.mac_address, body.duid, body.hostname, user=user
        )
    # #6208 — before the row is inserted, so a lease pull that reads this
    # reservation off the server waits for the commit (``lock_order``). Before
    # the scope's gate, as the pull takes them.
    await lock_reservation_gate(db, scope.group_id, exclusive=False)
    # #6829 — the address row before the reservation, the order an import and
    # a delete take them in.
    if not await hold_scope_for_reservation(db, scope.id):
        raise HTTPException(status_code=404, detail="Scope not found")
    await lock_reservation_rows(db, [], scope.subnet_id, [body.ip_address])
    st = DHCPStaticAssignment(
        scope_id=scope_id,
        created_by_user_id=user.id,
        **body.model_dump(exclude={"scope_id", "force"}),
    )
    db.add(st)
    await db.flush()
    removed = await push_static_change(db, st, action="create")
    collect_wake(dhcp_group_channel(scope.group_id))
    notes: list[str] = []
    await upsert_ipam_for_static(
        db,
        scope,
        st,
        user=user,
        warnings=notes,
        asked=requested_of_new(st),
    )
    notes += await settle_moved_reservation(db, scope, st, removed, user=user)
    await _recount_subnet(db, scope.subnet_id)
    write_audit(
        db,
        user=user,
        action="create",
        resource_type="dhcp_static_assignment",
        resource_id=str(st.id),
        resource_display=f"{body.mac_address or body.duid}->{body.ip_address}",
        new_value=body.model_dump(mode="json"),
    )
    # #6340 — read back before the commit: it frees the row for a delete.
    await db.flush()
    await db.refresh(st)
    await db.commit()
    st.warnings = notes
    return st


@router.put("/statics/{static_id}", response_model=StaticResponse)
async def update_static(
    static_id: uuid.UUID, body: StaticUpdate, db: DB, user: CurrentUser
) -> DHCPStaticAssignment:
    st = await db.get(DHCPStaticAssignment, static_id)
    if st is None:
        raise HTTPException(status_code=404, detail="Static assignment not found")
    scope = await db.get(DHCPScope, st.scope_id)
    if scope is None:
        raise HTTPException(status_code=404, detail="Scope not found")
    # Capture the old MAC + IP before mutating so the write-through can
    # remove-then-add on Windows if either changed (#426 — Windows can't
    # relocate a reservation's IP via Set-).
    prev_mac = str(st.mac_address) if st.mac_address else None
    prev_ip = str(st.ip_address)
    # #1563 — explicit null clears client_id / duid / options_override /
    # ip_address_id; null for a NOT NULL column is a 422.
    changes = resolve_update_changes(
        body,
        clearable={"client_id", "duid", "mac_address", "options_override", "ip_address_id"},
        non_nullable={"ip_address", "hostname", "description", "tags"},
        exclude={"force"},
    )
    if changes.get("options_override"):
        changes["options_override"] = normalize_options(changes["options_override"])
        await validate_dhcp_options(
            db,
            changes["options_override"],
            group_id=None,  # rendered by Kea / FortiGate only (#1296)
            address_family=scope.address_family or "ipv4",
            previous=st.options_override or {},
        )
    # #3076 — a field sent back at the value the row already holds is not a
    # change. A dialog opened on a stale row resends every field, and writing
    # them through would revert whatever another surface (an IPAM inline
    # edit) stored since.
    changes = {k: v for k, v in changes.items() if not _same_value(k, getattr(st, k), v)}
    new_ip = changes.get("ip_address", str(st.ip_address))
    new_mac = changes["mac_address"] if "mac_address" in changes else st.mac_address
    new_duid = changes["duid"] if "duid" in changes else st.duid
    if "mac_address" in changes or "duid" in changes:
        # The reservation must still carry an identifier its scope accepts —
        # clearing the MAC is fine on a v6 one that keeps its DUID (#3900).
        resolve_static_identity(scope, new_mac, new_duid)
    if {"ip_address", "mac_address", "duid"} & changes.keys():
        await _conflict_check(
            db,
            scope,
            new_ip,
            str(new_mac) if new_mac else None,
            exclude_id=st.id,
            duid=new_duid,
        )
    if "hostname" in changes:
        name_err = await static_hostname_zone_error(
            db, scope, changes["hostname"], new_ip, user=user
        )
        if name_err is not None:
            raise HTTPException(status_code=422, detail=name_err)
    # A new case of the same name moves no record, so no CNAME can be in its way.
    renamed = "hostname" in changes and not same_dns_name(st.hostname, changes["hostname"])
    if renamed or "ip_address" in changes:
        cname_err = await static_hostname_cname_error(
            db, scope, changes.get("hostname", st.hostname), new_ip, user=user
        )
        if cname_err is not None:
            raise HTTPException(status_code=409, detail=cname_err)
    # #6229 — a move can change the zone the name lands in, too.
    if {"hostname", "ip_address"} & changes.keys() and not body.force:
        await _confirm_reservation(
            db,
            scope,
            new_ip,
            str(new_mac) if new_mac else None,
            new_duid,
            changes.get("hostname", st.hostname),
            user=user,
            static_id=st.id,
            takeover="ip_address" in changes,
        )
    if changes:
        # #6828 — the address rows, then the reservation, the order an import
        # and a delete take them in. One that got there first has removed it.
        await lock_reservation_gate(db, scope.group_id, exclusive=False)  # #6208
        await hold_scope_for_reservation(db, scope.id)
        await lock_reservation_rows(db, [static_id], scope.subnet_id, [str(new_ip)])
        held = await db.scalar(
            select(DHCPStaticAssignment.id)
            .where(DHCPStaticAssignment.id == static_id)
            .with_for_update(key_share=True)
        )
        if held is None:
            raise HTTPException(status_code=404, detail="Static assignment not found")
    before = snapshot(st, changes)
    for k, v in changes.items():
        setattr(st, k, v)
    await db.flush()
    if not changes:
        # Nothing differs from what is stored: no push, no IPAM / DNS write.
        return st
    removed = await push_static_change(
        db,
        st,
        action="update",
        prev_mac=prev_mac,
        prev_ip=prev_ip,
        hostname_changed="hostname" in changes,
    )
    collect_wake(dhcp_group_channel(scope.group_id))
    notes: list[str] = []
    await upsert_ipam_for_static(
        db,
        scope,
        st,
        action="update",
        user=user,
        warnings=notes,
        asked=requested_labels(changes),
    )
    notes += await settle_moved_reservation(db, scope, st, removed, user=user)
    await _recount_subnet(db, scope.subnet_id)
    write_audit(
        db,
        user=user,
        action="update",
        resource_type="dhcp_static_assignment",
        resource_id=str(st.id),
        resource_display=f"{st.mac_address or st.duid}->{st.ip_address}",
        **audit_diff(before, changes),
    )
    # #6340 — read back before the commit: it frees the row for a delete.
    await db.flush()
    await db.refresh(st)
    await db.commit()
    st.warnings = notes
    return st


class StaticAlias(BaseModel):
    fqdn: str
    record_type: str
    value: str


class StaticDeletePreview(BaseModel):
    # The DNS aliases deleting the reservation moves to the Trash (#6135), not
    # those that stay with an address it gives back (#6712). ``aliases`` names
    # those the caller may read.
    alias_count: int
    aliases: list[StaticAlias]


@router.get("/statics/{static_id}/delete-preview", response_model=StaticDeletePreview)
async def preview_delete_static(
    static_id: uuid.UUID, db: DB, user: CurrentUser
) -> StaticDeletePreview:
    st = await db.get(DHCPStaticAssignment, static_id)
    if st is None:
        raise HTTPException(status_code=404, detail="Static assignment not found")
    records = await static_aliases(db, st)
    records_read = type_level_allows(user, "read", "dns_record")
    named = [
        StaticAlias(fqdn=r.fqdn, record_type=r.record_type, value=r.value)
        for r in records
        if records_read
        and (
            user_has_permission(user, "read", "dns_record")
            or user_has_permission(user, "read", "dns_zone", str(r.zone_id))
        )
    ]
    return StaticDeletePreview(alias_count=len(records), aliases=named)


@router.delete("/statics/{static_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_static(static_id: uuid.UUID, db: DB, user: CurrentUser) -> None:
    st = await db.get(DHCPStaticAssignment, static_id)
    if st is None:
        raise HTTPException(status_code=404, detail="Static assignment not found")
    scope = await db.get(DHCPScope, st.scope_id)
    if scope is not None:
        collect_wake(dhcp_group_channel(scope.group_id))
        # #6208 — the locks of an edit, before the push: an address edit holding
        # the row still sees the reservation and would push it to Windows again
        # after it was removed there.
        await lock_reservation_gate(db, scope.group_id, exclusive=False)
        await hold_scope_for_reservation(db, scope.id)
        await lock_reservation_rows(db, [static_id], scope.subnet_id, [str(st.ip_address)])
        held = await db.scalar(
            select(DHCPStaticAssignment.id)
            .where(DHCPStaticAssignment.id == static_id)
            .with_for_update()
        )
        if held is None:
            raise HTTPException(status_code=404, detail="Static assignment not found")
        # As the writer that was waited for left it.
        await db.refresh(st)
    deleted_row = await audit_deleted_row(db, st)  # #883 — the whole row, before the teardown
    await push_static_change(db, st, action="delete")
    ip_audits: list[AuditLog] = []
    handovers = await detach_ipam_for_static(db, st, user=user, audits=ip_audits)
    write_audit(
        db,
        user=user,
        action="delete",
        resource_type="dhcp_static_assignment",
        resource_id=str(st.id),
        resource_display=f"{st.mac_address or st.duid}->{st.ip_address}",
        # The whole row (#883). A lease pull that read the server before this
        # delete looks here (``pull_leases._removed_since``) and does not make
        # it again.
        old_value=deleted_row,
    )
    await db.delete(st)
    # #1274 — a row handed to a live lease gets its DDNS back, but only once
    # the reservation is gone: DDNS lets a reservation's hostname win.
    await db.flush()
    if scope is not None:
        await _recount_subnet(db, scope.subnet_id)
    await publish_handover_ddns(db, handovers)
    db.add_all(ip_audits)
    await db.commit()
