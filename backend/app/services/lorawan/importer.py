"""CSV import of an estate's existing LoRaWAN gateway inventory (#4747).

Shape follows ``services/dicom/importer.py``: a **preview** that is pure
planning with zero writes, then a **commit** that re-plans from the same
request body and applies it, so the server holds no state between the two.

* The join key is the gateway EUI-64, however it is written
  (``aa:bb:..``, ``AA-BB-..`` or plain hex).
* The address column is optional. A blank one registers an unanchored
  gateway; a supplied address that IPAM does not hold is a row error,
  because an import enriches the inventory and does not invent it.
* Only cells that are mapped *and* filled are written, so re-importing a
  partial export never blanks a value.

Per-row errors never abort the batch. No network I/O, and there is no
column for a root or session key.
"""

from __future__ import annotations

import ipaddress
import re
import uuid
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

import structlog
from sqlalchemy import cast, select
from sqlalchemy.dialects.postgresql import INET
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.audit import AuditLog
from app.models.ipam import IPAddress, Subnet
from app.models.lorawan import LORAWAN_CHANNEL_PLANS, LoRaWANGateway
from app.services.csv_text import CSVReadError, read_csv_table
from app.services.ipam.live_address import live_subnet_clause
from app.services.lorawan.registry import normalize_eui

logger = structlog.get_logger(__name__)

# The commit writes one audit row per gateway inside one transaction, so
# the batch is bounded. A larger estate splits the file.
MAX_IMPORT_ROWS = 2000
MAX_CSV_CHARS = 2_000_000

# Fields a CSV column can be mapped onto. The router's column-map schema
# mirrors this tuple, so keep the two in step.
IMPORTABLE_FIELDS: tuple[str, ...] = (
    "gateway_eui",
    "address",
    "name",
    "vendor",
    "model_name",
    "location",
    "channel_plan",
    "port",
    "notes",
)

_CAPPED_FIELDS: tuple[str, ...] = ("name", "vendor", "model_name", "location")
_MAX_FIELD_LEN = 255

_NON_ALNUM = re.compile(r"[^a-z0-9]+")
# Looked up with every separator removed, so ``eu 868`` and ``as923_2`` match.
_PLANS_BY_TOKEN: dict[str, str] = {_NON_ALNUM.sub("", p.lower()): p for p in LORAWAN_CHANNEL_PLANS}


class LoRaWANImportError(ValueError):
    """The request is unusable as a whole (bad header, over the cap)."""


@dataclass
class ParsedRow:
    """One CSV data row after column mapping and value validation."""

    line: int
    gateway_eui: str
    address: str | None = None
    fields: dict[str, Any] = field(default_factory=dict)
    error: str | None = None


@dataclass
class PlannedRow:
    """What the import would do (preview) or did (commit) with one row."""

    line: int
    gateway_eui: str
    action: str  # create / update / skip / error
    reason: str = ""
    address: str = ""
    ip_address_id: uuid.UUID | None = None
    fields: dict[str, Any] = field(default_factory=dict)


@dataclass
class ImportOutcome:
    created: int = 0
    updated: int = 0
    skipped: int = 0
    errors: int = 0
    gateway_ids: list[uuid.UUID] = field(default_factory=list)


def _token(value: str) -> str:
    return _NON_ALNUM.sub("_", value.strip().lower()).strip("_")


def _resolve_headers(fieldnames: Sequence[str], column_map: Mapping[str, str]) -> dict[str, str]:
    """Map each requested field onto the header string in the file.

    A mapped column the file does not have fails the request: a mistyped
    mapping would otherwise look like a successful import.
    """
    if not fieldnames:
        raise LoRaWANImportError("CSV has no header row")
    available = {_token(h): h for h in fieldnames if h}
    resolved: dict[str, str] = {}
    missing: list[str] = []
    for target, wanted in column_map.items():
        if target not in IMPORTABLE_FIELDS or not wanted:
            continue
        actual = available.get(_token(wanted))
        if actual is None:
            missing.append(wanted)
        else:
            resolved[target] = actual
    if missing:
        raise LoRaWANImportError(
            "column(s) not found in the CSV header: "
            + ", ".join(sorted(missing))
            + f" (header is: {', '.join(h for h in fieldnames if h)})"
        )
    if "gateway_eui" not in resolved:
        raise LoRaWANImportError(
            "column_map.gateway_eui must name a column present in the CSV header"
        )
    return resolved


def _parse_one(line: int, raw_row: Mapping[str, Any], headers: Mapping[str, str]) -> ParsedRow:
    def cell(target: str) -> str:
        header = headers.get(target)
        value = raw_row.get(header) if header is not None else None
        return str(value).strip() if value is not None else ""

    raw_eui = cell("gateway_eui")
    if not raw_eui:
        return ParsedRow(line=line, gateway_eui="", error="missing gateway EUI")
    try:
        eui = normalize_eui(raw_eui)
    except ValueError as exc:
        return ParsedRow(line=line, gateway_eui=raw_eui, error=str(exc))

    def bad(reason: str) -> ParsedRow:
        return ParsedRow(line=line, gateway_eui=eui, error=reason)

    address: str | None = None
    if address_cell := cell("address"):
        try:
            address = str(ipaddress.ip_address(address_cell.split("/", 1)[0]))
        except ValueError:
            return bad(f"{address_cell!r} is not a valid IP address")

    fields: dict[str, Any] = {}
    if port_cell := cell("port"):
        try:
            port = int(port_cell)
        except ValueError:
            return bad(f"port {port_cell!r} is not a number")
        if not 1 <= port <= 65535:
            return bad(f"port {port} is outside 1-65535")
        fields["port"] = port

    if plan_cell := cell("channel_plan"):
        plan = _PLANS_BY_TOKEN.get(_NON_ALNUM.sub("", plan_cell.lower()))
        if plan is None:
            return bad(
                f"unknown channel plan {plan_cell!r} "
                f"(expected one of {', '.join(sorted(LORAWAN_CHANNEL_PLANS))})"
            )
        fields["channel_plan"] = plan

    for target in (*_CAPPED_FIELDS, "notes"):
        value = cell(target)
        if not value:
            continue
        if "\x00" in value:
            return bad(f"{target} contains a NUL character")
        if target in _CAPPED_FIELDS and len(value) > _MAX_FIELD_LEN:
            return bad(f"{target} is longer than {_MAX_FIELD_LEN} characters")
        fields[target] = value

    return ParsedRow(line=line, gateway_eui=eui, address=address, fields=fields)


def parse_rows(
    csv_text: str, *, column_map: Mapping[str, str], delimiter: str = ","
) -> list[ParsedRow]:
    """Parse and validate the CSV. Whole-request problems raise."""
    if len(csv_text) > MAX_CSV_CHARS:
        raise LoRaWANImportError(f"CSV body exceeds {MAX_CSV_CHARS} characters")
    # Spreadsheets on Windows prepend a UTF-8 BOM to the first header.
    body = csv_text.lstrip("\ufeff").strip()
    if not body:
        raise LoRaWANImportError("CSV body is empty")
    try:
        table = read_csv_table(body, delimiter=delimiter)
    except CSVReadError as exc:
        raise LoRaWANImportError(str(exc)) from exc
    headers = _resolve_headers(table.fieldnames, column_map)

    rows: list[ParsedRow] = []
    for line, raw_row in enumerate(table.rows, start=1):
        # A spreadsheet's trailing ",,," rows are not data and do not count.
        if not any((v or "").strip() for v in raw_row.values() if isinstance(v, str)):
            continue
        if len(rows) >= MAX_IMPORT_ROWS:
            raise LoRaWANImportError(
                f"CSV has more than {MAX_IMPORT_ROWS} data rows; split the file"
            )
        rows.append(_parse_one(line, raw_row, headers))
    return rows


async def _resolve_addresses(
    db: AsyncSession,
    addresses: Sequence[str],
    space_id: uuid.UUID | None,
    may_see: Callable[[IPAddress], bool],
) -> dict[str, list[uuid.UUID]]:
    """Every live IPAM row per literal that the caller may see.

    An IP can exist in several spaces. A row ``may_see`` refuses reads like one
    IPAM does not hold, so the
    import neither confirms an address nor anchors to it (which would show
    its hostname) for a caller with no IPAM read.
    """
    if not addresses:
        return {}
    stmt = select(IPAddress).where(
        IPAddress.address.in_([cast(a, INET) for a in addresses]), live_subnet_clause()
    )
    if space_id is not None:
        stmt = stmt.join(Subnet, Subnet.id == IPAddress.subnet_id).where(
            Subnet.space_id == space_id
        )
    found: dict[str, list[uuid.UUID]] = {}
    for row in (await db.execute(stmt)).scalars():
        if may_see(row):
            found.setdefault(str(row.address), []).append(row.id)
    return found


async def _existing_gateways(db: AsyncSession, euis: Sequence[str]) -> dict[str, LoRaWANGateway]:
    if not euis:
        return {}
    rows = (
        await db.execute(select(LoRaWANGateway).where(LoRaWANGateway.gateway_eui.in_(euis)))
    ).scalars()
    return {row.gateway_eui: row for row in rows}


async def plan_import(
    db: AsyncSession,
    parsed: Sequence[ParsedRow],
    *,
    may_see: Callable[[IPAddress], bool],
    overwrite_existing: bool = False,
    space_id: uuid.UUID | None = None,
) -> list[PlannedRow]:
    """Turn parsed rows into a create / update / skip / error plan. No writes."""
    resolved = await _resolve_addresses(
        db, sorted({r.address for r in parsed if r.address}), space_id, may_see
    )
    existing = await _existing_gateways(db, [r.gateway_eui for r in parsed if not r.error])

    plan: list[PlannedRow] = []
    seen: set[str] = set()
    for row in parsed:
        planned = PlannedRow(
            line=row.line,
            gateway_eui=row.gateway_eui,
            action="error",
            address=row.address or "",
            fields=row.fields,
        )
        plan.append(planned)
        if row.error:
            planned.reason = row.error
            continue
        if row.gateway_eui in seen:
            planned.reason = "duplicate gateway EUI earlier in this file"
            continue
        seen.add(row.gateway_eui)

        if row.address:
            matches = resolved.get(row.address, [])
            if not matches:
                planned.reason = (
                    "no IPAM address you can read matches; allocate it in IPAM first, "
                    "or leave the address blank"
                )
                continue
            if len(matches) > 1:
                planned.reason = (
                    f"{len(matches)} IPAM addresses share this IP across spaces; "
                    "choose an IP space"
                )
                continue
            planned.ip_address_id = matches[0]

        if row.gateway_eui not in existing:
            planned.action = "create"
        elif overwrite_existing:
            planned.action = "update"
        else:
            planned.action = "skip"
            planned.reason = "gateway EUI already registered; turn on overwrite to update"
    return plan


async def apply_plan(db: AsyncSession, plan: Sequence[PlannedRow], *, user: Any) -> ImportOutcome:
    """Apply a plan from :func:`plan_import`, built in this transaction.

    Writes one audit row per created or updated gateway. The caller commits,
    so the whole import lands or none of it does.
    """
    outcome = ImportOutcome(
        errors=sum(1 for r in plan if r.action == "error"),
        skipped=sum(1 for r in plan if r.action == "skip"),
    )
    actionable = [r for r in plan if r.action in {"create", "update"}]
    # Only rows planned as updates may touch a registered gateway. A "create"
    # whose EUI someone else registered since the plan hits the unique
    # constraint, so it is never an overwrite nobody asked for.
    existing = await _existing_gateways(
        db, [r.gateway_eui for r in actionable if r.action == "update"]
    )

    anchors = [r.ip_address_id for r in actionable if r.ip_address_id is not None]
    subnet_by_ip: dict[uuid.UUID, uuid.UUID] = {}
    if anchors:
        subnet_by_ip = {
            ip_id: subnet_id
            for ip_id, subnet_id in (
                await db.execute(
                    select(IPAddress.id, IPAddress.subnet_id).where(IPAddress.id.in_(anchors))
                )
            ).all()
        }

    written: list[tuple[PlannedRow, LoRaWANGateway, str, dict[str, Any] | None]] = []
    for row in actionable:
        gateway = existing.get(row.gateway_eui)
        old: dict[str, Any] | None = None
        if gateway is None:
            gateway = LoRaWANGateway(gateway_eui=row.gateway_eui)
            db.add(gateway)
            row.action = "create"
            outcome.created += 1
        else:
            old = {key: getattr(gateway, key) for key in row.fields}
            old["seen_via"] = gateway.seen_via
            if row.ip_address_id is not None:
                old["ip_address_id"] = str(gateway.ip_address_id) if gateway.ip_address_id else None
            row.action = "update"
            outcome.updated += 1
        for key, value in row.fields.items():
            setattr(gateway, key, value)
        # A file with no address for this row must not unanchor the gateway.
        if row.ip_address_id is not None:
            gateway.ip_address_id = row.ip_address_id
            gateway.subnet_id = subnet_by_ip.get(row.ip_address_id)
        gateway.seen_via = "import"
        written.append((row, gateway, row.action, old))

    await db.flush()
    for row, gateway, action, old in written:
        new_value: dict[str, Any] = {
            "gateway_eui": row.gateway_eui,
            "seen_via": gateway.seen_via,
            **row.fields,
        }
        if row.ip_address_id is not None:
            new_value["ip_address_id"] = str(row.ip_address_id)
        db.add(
            AuditLog(
                user_id=getattr(user, "id", None),
                user_display_name=getattr(user, "display_name", "system"),
                auth_source=getattr(user, "auth_source", "system"),
                action=action,
                resource_type="lorawan_gateway",
                resource_id=str(gateway.id),
                resource_display=gateway.name or gateway.gateway_eui,
                old_value=old,
                new_value=new_value,
                result="success",
            )
        )
        outcome.gateway_ids.append(gateway.id)

    logger.info(
        "lorawan_gateway_import_applied",
        created=outcome.created,
        updated=outcome.updated,
        skipped=outcome.skipped,
        errors=outcome.errors,
    )
    return outcome
