"""IPAM export — CSV, JSON, XLSX serialisation of a subtree.

``export_subtree`` returns a ``(bytes, content_type, filename)`` tuple —
the router streams this back to the client.  The caller selects the
scope (an IP space, a block, or a single subnet); the exporter walks
down the hierarchy and collects everything below the root.
"""

from __future__ import annotations

import csv
import io
import ipaddress
import json
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Literal

from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.ipam import IPAddress, IPBlock, IPSpace, Subnet
from app.services.custom_field_text import custom_field_json
from app.services.ipam.host_name import current_fqdn

Format = Literal["csv", "json", "xlsx"]

SUBNET_COLUMNS = [
    "space",
    "block",
    "network",
    "name",
    "description",
    "gateway",
    "vlan_id",
    "vxlan_id",
    "status",
    "domain_name",
    "dns_servers",
    "tags",
    "total_ips",
    "allocated_ips",
    "utilization_percent",
]

# Columns the exporter writes that are derived, not settable: the importer
# skips them instead of storing them as custom fields (#4289). Kept beside
# the column lists above so a new computed column is declared once.
SUBNET_COMPUTED_COLUMNS = frozenset({"total_ips", "allocated_ips", "utilization_percent"})
ADDRESS_COMPUTED_COLUMNS = frozenset({"last_seen_at"})

# Column order used by the address CSV / XLSX. Matches the field names the
# subnet-scoped importer recognises so a subnet export with
# ``include_addresses=true`` round-trips cleanly back through
# ``POST /ipam/import/addresses/commit``.
ADDRESS_COLUMNS = [
    "subnet",
    "address",
    "status",
    "hostname",
    "fqdn",
    "mac_address",
    "duid",
    "description",
    "icon",
    "tags",
    "last_seen_at",
]


# Prefix the CSV / XLSX exports put on a custom field column whose name would
# otherwise read as a built-in column on import (a field called ``tags`` or
# ``status``), so the file holds both and the importer tells them apart (#5617).
CUSTOM_FIELD_PREFIX = "cf:"

# What the importer reads as a built-in column besides the exported ones: the
# header aliases it accepts. A custom field called any of these is prefixed.
_COLUMN_ALIASES = frozenset(
    {
        "vlan",
        "vlan_id",
        "vxlan",
        "vxlan_id",
        "block_network",
        "space_name",
        "domain_name",
        "ip",
        "ip_address",
        "mac",
        "custom_fields",
        "customfields",
    }
)


# ``_csv_is_address_payload`` takes a CSV with a ``network`` column for subnets.
_ADDRESS_RESERVED = frozenset({"network"})


def _norm_column(name: str) -> str:
    return name.strip().lower().replace(" ", "_")


def _cf_header(key: str, builtin: list[str], reserved: frozenset[str] = frozenset()) -> str:
    """The column header for custom field ``key``: bare, unless the importer
    would read it as a built-in column or as an already prefixed one.
    ``reserved`` names a column the file's reader keys on even though the sheet
    does not carry it (``network``, which turns an address CSV into a subnet one)."""
    norm = _norm_column(key)
    if (
        norm in builtin
        or norm in reserved
        or norm in _COLUMN_ALIASES
        or norm in SUBNET_COMPUTED_COLUMNS
        or norm in ADDRESS_COMPUTED_COLUMNS
        or key.strip().lower().startswith(CUSTOM_FIELD_PREFIX)
    ):
        return CUSTOM_FIELD_PREFIX + key
    return key


@dataclass
class ExportBundle:
    space: dict[str, Any] | None
    blocks: list[dict[str, Any]]
    subnets: list[dict[str, Any]]
    addresses: list[dict[str, Any]]
    # What the caller asked for, not whether any address rows turned up:
    # the CSV shape follows the request so a scope with no addresses does
    # not silently change table (#2420).
    include_addresses: bool = False


def _true_total_ips(subnet: Subnet) -> int:
    """The subnet's real size. ``Subnet.total_ips`` is clamped to BIGINT
    (2^63 - 1) for IPv6, which exported a /64 as that cap and a /63 as the
    same number (#3322); an IPv6 row is sized from its CIDR instead."""
    net = ipaddress.ip_network(str(subnet.network), strict=False)
    if net.version == 6:
        return net.num_addresses
    return subnet.total_ips


def _dt(value: datetime | None) -> str | None:
    return value.isoformat() if value else None


async def _collect(
    db: AsyncSession,
    *,
    space_id: uuid.UUID | None,
    block_id: uuid.UUID | None,
    subnet_id: uuid.UUID | None,
    include_addresses: bool,
) -> ExportBundle:
    if not any([space_id, block_id, subnet_id]):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Export requires one of space_id, block_id, or subnet_id",
        )

    # Resolve scope
    space: IPSpace | None
    blocks_raw: list[IPBlock]
    subnets: list[Subnet]

    if subnet_id:
        subnet = await db.get(Subnet, subnet_id)
        if subnet is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Subnet not found")
        space = await db.get(IPSpace, subnet.space_id)
        subnets = [subnet]
        blocks_raw = []
        block = await db.get(IPBlock, subnet.block_id) if subnet.block_id else None
        if block:
            blocks_raw.append(block)
    elif block_id:
        block = await db.get(IPBlock, block_id)
        if block is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Block not found")
        space = await db.get(IPSpace, block.space_id)
        all_blocks_res = await db.execute(select(IPBlock).where(IPBlock.space_id == block.space_id))
        all_blocks = list(all_blocks_res.scalars().all())
        block_net = ipaddress.ip_network(str(block.network), strict=False)
        blocks_raw = [
            b for b in all_blocks if _is_subnet_of(str(b.network), block_net) or b.id == block.id
        ]
        block_ids = {b.id for b in blocks_raw}
        subnets_res = await db.execute(select(Subnet).where(Subnet.block_id.in_(block_ids)))
        subnets = list(subnets_res.scalars().all())
    else:
        space = await db.get(IPSpace, space_id)
        if space is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="IP space not found")
        blocks_res = await db.execute(select(IPBlock).where(IPBlock.space_id == space.id))
        blocks_raw = list(blocks_res.scalars().all())
        subnets_res = await db.execute(select(Subnet).where(Subnet.space_id == space.id))
        subnets = list(subnets_res.scalars().all())

    if space is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Parent IP space not found"
        )

    block_by_id = {b.id: b for b in blocks_raw}
    space_name = space.name

    blocks_payload = [
        {
            "id": str(b.id),
            "parent_block_id": str(b.parent_block_id) if b.parent_block_id else None,
            "network": str(b.network),
            "name": b.name,
            "description": b.description,
            "utilization_percent": b.utilization_percent,
            "allocated_ips": b.allocated_ips,
            "tags": b.tags or {},
            "custom_fields": b.custom_fields or {},
        }
        for b in blocks_raw
    ]
    subnets_payload = [
        {
            "space": space_name,
            "block": str(block_by_id[s.block_id].network) if s.block_id in block_by_id else None,
            "network": str(s.network),
            "name": s.name,
            "description": s.description,
            "gateway": str(s.gateway) if s.gateway else None,
            "vlan_id": s.vlan_id,
            "vxlan_id": s.vxlan_id,
            "status": s.status,
            "domain_name": s.domain_name or None,
            "dns_servers": [str(a) for a in s.dns_servers or []],
            "total_ips": _true_total_ips(s),
            "allocated_ips": s.allocated_ips,
            "utilization_percent": s.utilization_percent,
            "tags": s.tags or {},
            "custom_fields": s.custom_fields or {},
        }
        for s in subnets
    ]

    addresses_payload: list[dict[str, Any]] = []
    if include_addresses and subnets:
        subnet_ids = [s.id for s in subnets]
        addrs_res = await db.execute(select(IPAddress).where(IPAddress.subnet_id.in_(subnet_ids)))
        subnet_nets = {s.id: str(s.network) for s in subnets}
        for a in addrs_res.scalars().all():
            addresses_payload.append(
                {
                    "subnet": subnet_nets.get(a.subnet_id),
                    "address": str(a.address),
                    "status": a.status,
                    "hostname": a.hostname,
                    "fqdn": current_fqdn(a.hostname, a.fqdn),
                    "mac_address": str(a.mac_address) if a.mac_address else None,
                    "duid": a.duid,
                    "description": a.description,
                    # #5022 — the explicit icon only; an automatic one is
                    # derived on read and would pin on import.
                    "icon": a.icon,
                    "tags": a.tags or {},
                    "last_seen_at": _dt(a.last_seen_at),
                    "custom_fields": a.custom_fields or {},
                }
            )

    return ExportBundle(
        space={"id": str(space.id), "name": space.name, "description": space.description},
        blocks=blocks_payload,
        subnets=subnets_payload,
        addresses=addresses_payload,
        include_addresses=include_addresses,
    )


def _is_subnet_of(
    child: str,
    parent_net: ipaddress.IPv4Network | ipaddress.IPv6Network,
) -> bool:
    try:
        child_net = ipaddress.ip_network(child, strict=False)
    except ValueError:
        return False
    if child_net.version != parent_net.version:
        return False
    return child_net.subnet_of(parent_net)  # type: ignore[arg-type]


# ── Formula-injection hardening (OWASP CSV injection) ──────────────────────────
#
# A spreadsheet treats a cell whose text starts with ``=``, ``+``, ``-`` or
# ``@`` (or a leading TAB / CR that Excel strips before parsing) as a formula.
# An operator-supplied hostname / description / custom-field value such as
# ``=HYPERLINK("http://evil","click")`` would then execute when the exported
# file is opened. Prefix any such value with a single quote so the spreadsheet
# renders it as literal text — the apostrophe is the canonical,
# Excel/LibreOffice-recognised escape and stays hidden in the cell display.
# Header cells take the same escape: a custom-field key is operator-supplied
# text too, and the importer strips it back off (``unescape_cell``).
_FORMULA_TRIGGERS = ("=", "+", "-", "@", "\t", "\r")


def _sanitize_cell(value: Any) -> Any:
    """Neutralise spreadsheet formula-injection in a user-controlled cell.

    Only string values that begin with a formula trigger are touched; numbers,
    ``None`` and booleans pass through unchanged so numeric columns
    (``utilization_percent``, ``vlan_id``, …) keep their type in XLSX.
    """
    if isinstance(value, str) and value.lstrip("'").startswith(_FORMULA_TRIGGERS):
        # Also when apostrophes come first: ``'=lit`` is written ``''=lit``, so
        # the importer can tell it from an escaped ``=lit`` (#4351).
        return "'" + value
    return value


def _xlsx_number(value: Any) -> Any:
    """An integer past 2^53 goes into XLSX as text. A spreadsheet number is a
    double, so openpyxl writes 2^64 as ``1.844674407370955E+19`` -- an IPv6
    /64's size off by 2048 (#3322). Text keeps every digit."""
    if isinstance(value, int) and not isinstance(value, bool) and abs(value) > 2**53:
        return str(value)
    return value


# XML has no U+FFFE and U+FFFF, and openpyxl does not look for them.
_NOT_XML = {0xFFFE: " ", 0xFFFF: " "}


def _xlsx_text(value: Any) -> Any:
    """``value`` without the control characters a sheet cannot hold: openpyxl
    refuses them, and one stored character failed the whole export. Tabs and
    line breaks stay. CSV and JSON carry the value as stored."""
    from openpyxl.cell.cell import ILLEGAL_CHARACTERS_RE  # noqa: PLC0415

    if isinstance(value, str):
        return ILLEGAL_CHARACTERS_RE.sub(" ", value).translate(_NOT_XML)
    return value


def _col_cell(key: str, value: Any) -> Any:
    """A fixed-column value as a CSV / XLSX cell. ``tags`` is an object, written
    as compact JSON text (empty as a blank cell) that the importer decodes
    (#5381); ``dns_servers`` is a list, written comma-separated; every other
    column is a scalar."""
    if key == "tags":
        return custom_field_json(value) if value else None
    if key == "dns_servers":
        return _sanitize_cell(", ".join(value)) if value else None
    return _sanitize_cell(value)


def _cf_cell(value: Any) -> Any:
    """A custom-field value as a spreadsheet / CSV cell. A list or object (the
    API stores any JSON) is written as compact JSON text: openpyxl refuses to
    write one (the XLSX export answered 500) and csv would write a Python repr
    (#4282). Scalars go through ``_sanitize_cell`` unchanged. The importer reads
    JSON-looking text back into the same list / object."""
    if isinstance(value, (list, dict)):
        return custom_field_json(value)
    return _sanitize_cell(value)


# Public names for the other spreadsheet exporters (the DNS zone records sheet,
# #2139), so the escape stays one rule rather than a copy per exporter.
FORMULA_TRIGGERS = _FORMULA_TRIGGERS
sanitize_cell = _sanitize_cell
xlsx_text = _xlsx_text


def unescape_cell(value: Any) -> Any:
    """Undo the export's formula escape, and nothing more.

    The export writes one more apostrophe in front of any text whose part after
    its leading apostrophes begins with a formula trigger (``=v`` becomes
    ``'=v``, ``'=lit`` becomes ``''=lit``). This removes exactly one, so the
    round trip is exact. Text such as ``'abc`` is never touched, and nothing
    is ever evaluated: a leading ``=`` is text.
    """
    if isinstance(value, str) and value.startswith("'"):
        if value.lstrip("'").startswith(FORMULA_TRIGGERS):
            return value[1:]
    return value


# ── Serialisers ────────────────────────────────────────────────────────────────


def _addresses_to_csv(addresses: list[dict[str, Any]]) -> bytes:
    buf = io.StringIO()
    cf_keys: list[str] = []
    seen: set[str] = set()
    for row in addresses:
        for k in (row.get("custom_fields") or {}).keys():
            if k not in seen:
                seen.add(k)
                cf_keys.append(k)
    cf_headers = {k: _cf_header(k, ADDRESS_COLUMNS, _ADDRESS_RESERVED) for k in cf_keys}
    headers = ADDRESS_COLUMNS + list(cf_headers.values())
    writer = csv.DictWriter(buf, fieldnames=headers, extrasaction="ignore")
    writer.writerow({h: _sanitize_cell(h) for h in headers})
    for row in addresses:
        out = {k: _col_cell(k, row.get(k)) for k in ADDRESS_COLUMNS}
        for k in cf_keys:
            out[cf_headers[k]] = _cf_cell((row.get("custom_fields") or {}).get(k))
        writer.writerow(out)
    return buf.getvalue().encode("utf-8")


def _to_csv(bundle: ExportBundle) -> bytes:
    # CSV is a single-table format. With "Include IP addresses" ticked it
    # is the address table ONLY — the header shape
    # ``POST /ipam/import/addresses/commit`` accepts, so the export
    # round-trips through the importer (extra subnet columns would land in
    # the importer's custom fields). Subnet metadata for a block / space
    # scope comes from the CSV without the box, or JSON / XLSX / PDF,
    # which carry both (#2420). Keyed on the request, not on whether any
    # address rows exist, so the shape never flips with the data.
    if bundle.include_addresses:
        return _addresses_to_csv(bundle.addresses)

    buf = io.StringIO()
    cf_keys: list[str] = []
    seen: set[str] = set()
    for row in bundle.subnets:
        for k in (row.get("custom_fields") or {}).keys():
            if k not in seen:
                seen.add(k)
                cf_keys.append(k)
    cf_headers = {k: _cf_header(k, SUBNET_COLUMNS) for k in cf_keys}
    headers = SUBNET_COLUMNS + list(cf_headers.values())
    writer = csv.DictWriter(buf, fieldnames=headers, extrasaction="ignore")
    writer.writerow({h: _sanitize_cell(h) for h in headers})
    for row in bundle.subnets:
        out = {k: _col_cell(k, row.get(k)) for k in SUBNET_COLUMNS}
        for k in cf_keys:
            out[cf_headers[k]] = _cf_cell((row.get("custom_fields") or {}).get(k))
        writer.writerow(out)
    return buf.getvalue().encode("utf-8")


def _to_json(bundle: ExportBundle) -> bytes:
    payload = {
        "space": bundle.space,
        "blocks": bundle.blocks,
        "subnets": bundle.subnets,
        "addresses": bundle.addresses,
    }
    return json.dumps(payload, indent=2, default=str).encode("utf-8")


def _to_xlsx(bundle: ExportBundle) -> bytes:
    try:
        from openpyxl import Workbook
    except ImportError as exc:  # pragma: no cover
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="openpyxl is required for XLSX export but is not installed",
        ) from exc

    wb = Workbook()
    # Subnets sheet
    ws = wb.active
    ws.title = "subnets"
    cf_keys: list[str] = []
    seen: set[str] = set()
    for row in bundle.subnets:
        for k in (row.get("custom_fields") or {}).keys():
            if k not in seen:
                seen.add(k)
                cf_keys.append(k)
    headers = SUBNET_COLUMNS + [_cf_header(k, SUBNET_COLUMNS) for k in cf_keys]
    ws.append([_xlsx_text(_sanitize_cell(h)) for h in headers])
    for row in bundle.subnets:
        base = [_xlsx_number(_col_cell(k, row.get(k))) for k in SUBNET_COLUMNS]
        cf = row.get("custom_fields") or {}
        ws.append([_xlsx_text(v) for v in base + [_cf_cell(cf.get(k)) for k in cf_keys]])

    # Blocks sheet
    blocks_ws = wb.create_sheet("blocks")
    blocks_ws.append(
        [
            "id",
            "parent_block_id",
            "network",
            "name",
            "description",
            "utilization_percent",
            "tags",
        ]
    )
    for b in bundle.blocks:
        row = [
            b.get("id"),
            b.get("parent_block_id"),
            _sanitize_cell(b.get("network")),
            _sanitize_cell(b.get("name")),
            _sanitize_cell(b.get("description")),
            b.get("utilization_percent"),
            _col_cell("tags", b.get("tags")),
        ]
        blocks_ws.append([_xlsx_text(v) for v in row])

    # Addresses sheet — column order matches ADDRESS_COLUMNS so a
    # subnet XLSX export can be fed straight back into the importer.
    if bundle.addresses:
        addr_ws = wb.create_sheet("addresses")
        addr_cf_keys: list[str] = []
        addr_seen: set[str] = set()
        for row in bundle.addresses:
            for k in (row.get("custom_fields") or {}).keys():
                if k not in addr_seen:
                    addr_seen.add(k)
                    addr_cf_keys.append(k)
        addr_ws.append(
            [
                _xlsx_text(_sanitize_cell(h))
                for h in ADDRESS_COLUMNS
                + [_cf_header(k, ADDRESS_COLUMNS, _ADDRESS_RESERVED) for k in addr_cf_keys]
            ]
        )
        for a in bundle.addresses:
            base = [_col_cell(k, a.get(k)) for k in ADDRESS_COLUMNS]
            cf = a.get("custom_fields") or {}
            values = base + [_cf_cell(cf.get(k)) for k in addr_cf_keys]
            addr_ws.append([_xlsx_text(v) for v in values])

    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


# ── Public API ─────────────────────────────────────────────────────────────────


async def export_subtree(
    db: AsyncSession,
    *,
    space_id: uuid.UUID | None = None,
    block_id: uuid.UUID | None = None,
    subnet_id: uuid.UUID | None = None,
    format: Format = "csv",
    include_addresses: bool = False,
) -> tuple[bytes, str, str]:
    bundle = await _collect(
        db,
        space_id=space_id,
        block_id=block_id,
        subnet_id=subnet_id,
        include_addresses=include_addresses,
    )
    scope_name = bundle.space["name"] if bundle.space else "export"
    safe_name = str(scope_name).replace("/", "_").replace(" ", "_")
    # UTC timestamp in the filename so multiple exports on the same day
    # don't overwrite each other and file managers sort them in order.
    ts = datetime.now(UTC).strftime("%Y%m%d-%H%M%S")
    base = f"ipam-{safe_name}-{ts}"
    if format == "csv":
        return _to_csv(bundle), "text/csv", f"{base}.csv"
    if format == "json":
        return _to_json(bundle), "application/json", f"{base}.json"
    if format == "xlsx":
        return (
            _to_xlsx(bundle),
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            f"{base}.xlsx",
        )
    raise HTTPException(
        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        detail=f"Unsupported export format: {format}",
    )
