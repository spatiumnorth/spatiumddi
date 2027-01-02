"""Format parsers for IPAM import payloads.

Input formats supported:
- CSV (first row is header; columns: network, name, gateway, vlan_id,
  description, space, block, plus any custom field columns).
- JSON (either a plain list of subnet objects, or an object with
  ``spaces``, ``blocks``, ``subnets``, ``addresses`` keys for a full
  hierarchical dump as produced by the exporter).
- XLSX (workbook with a ``subnets`` sheet at minimum; optional
  ``spaces``, ``blocks``, ``addresses`` sheets).

All parsers return a :class:`ParsedPayload` — a format-neutral intermediate
that the importer consumes.
"""

from __future__ import annotations

import io
import json
from dataclasses import dataclass, field
from typing import Any

from fastapi import HTTPException, status

from app.services.csv_text import CSVReadError, read_csv_table
from app.services.ipam_io.export import (
    ADDRESS_COMPUTED_COLUMNS,
    CUSTOM_FIELD_PREFIX,
    SUBNET_COMPUTED_COLUMNS,
    unescape_cell,
)


@dataclass
class ParsedPayload:
    """Normalised import payload — lists of dict rows, one per resource type."""

    spaces: list[dict[str, Any]] = field(default_factory=list)
    blocks: list[dict[str, Any]] = field(default_factory=list)
    subnets: list[dict[str, Any]] = field(default_factory=list)
    addresses: list[dict[str, Any]] = field(default_factory=list)
    # Exporter-computed columns seen and ignored (#4289), for a preview note.
    skipped_columns: set[str] = field(default_factory=set)
    # One message per header that names the same column twice in a CSV / XLSX
    # table (#5617). Each cell lands under one key, so the second would
    # silently overwrite the first; the preview names it and the commit
    # refuses the file.
    duplicate_headers: list[str] = field(default_factory=list)


_KNOWN_SUBNET_COLUMNS = {
    "network",
    "name",
    "gateway",
    "vlan_id",
    "vxlan_id",
    "description",
    "status",
    "tags",
    "domain_name",
    "dns_servers",
    "space",
    "space_name",
    "block",
    "block_network",
}


_KNOWN_ADDRESS_COLUMNS = {
    "address",
    "ip",
    "ip_address",
    "hostname",
    "fqdn",
    "mac",
    "mac_address",
    "duid",
    "description",
    "status",
    "tags",
    "subnet",
    "icon",
}


def _coerce_int(v: Any) -> int | None:
    if v is None or v == "":
        return None
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def _row_to_subnet(
    row: dict[str, Any], skipped: set[str] | None = None, *, unescape: bool = True
) -> dict[str, Any]:
    """Coerce a generic row dict into a subnet dict with custom_fields.

    Columns in ``SUBNET_COMPUTED_COLUMNS`` are dropped (recorded in
    ``skipped``), not stored as custom fields (#4289)."""
    out: dict[str, Any] = {}
    custom: dict[str, Any] = {}
    for raw_key, value in row.items():
        if raw_key is None:
            continue
        key = unescape_cell(raw_key.strip()) if unescape else raw_key.strip()
        if not key:
            continue
        norm = key.lower()
        if value == "":
            value = None
        # Undo the export's formula escape (every value cell it writes) -- CSV
        # and XLSX only: the JSON export never adds it, so a JSON value such as
        # ``'-x`` is the operator's own text (#4448).
        if unescape:
            value = unescape_cell(value)
        if _is_prefixed_custom_field(key):
            # The exporter's name for a custom field that shares a built-in
            # column's name (#5617).
            custom[key[len(CUSTOM_FIELD_PREFIX) :].strip()] = value
        elif _norm_header(key) in SUBNET_COMPUTED_COLUMNS:
            if skipped is not None:
                skipped.add(_norm_header(key))
        elif norm == "tags":
            out["tags"] = _coerce_tags(value)
        elif norm in _KNOWN_SUBNET_COLUMNS:
            out[norm] = value
        elif norm in ("custom_fields", "customfields") and isinstance(value, dict):
            # Pass-through from our JSON exporter, as for addresses.
            custom.update(value)
        elif norm in {"vlan", "vlan id"}:
            out["vlan_id"] = value
        elif norm in {"vxlan", "vxlan id"}:
            out["vxlan_id"] = value
        else:
            # Everything unrecognised becomes a custom field.
            custom[key] = value
    if custom:
        out["custom_fields"] = custom
    # Normalise vlan_id
    if "vlan_id" in out:
        out["vlan_id"] = _coerce_int(out["vlan_id"])
    if "vxlan_id" in out:
        out["vxlan_id"] = _coerce_int(out["vxlan_id"])
    return out


def _is_prefixed_custom_field(key: str) -> bool:
    """``cf:<name>``: a custom field column the exporter prefixed (#5617)."""
    return key[: len(CUSTOM_FIELD_PREFIX)].lower() == CUSTOM_FIELD_PREFIX and bool(
        key[len(CUSTOM_FIELD_PREFIX) :].strip()
    )


_SUBNET_HEADER_ALIASES = {
    "vlan": "vlan_id",
    "vlan id": "vlan_id",
    "vxlan": "vxlan_id",
    "vxlan id": "vxlan_id",
}
_ADDRESS_HEADER_ALIASES = {
    "ip": "address",
    "ip_address": "address",
    "mac": "mac_address",
    "custom_fields": "custom_fields",
    "customfields": "custom_fields",
}


def _header_identity(header: str, addresses: bool) -> str:
    """The key the importer stores ``header``'s cells under (#5711).

    ``addresses`` says which table the file holds: a built-in column is one of
    THAT table's (``hostname`` is built in on an address sheet, a custom field
    on a subnet sheet), mirroring ``_row_to_subnet`` / ``_row_to_address``. A
    ``cf:<name>`` header stores the custom field ``<name>`` verbatim, the same
    key as a bare ``<name>`` header, so the two share an identity; any other
    header becomes a custom field under its own text, so ``Cost Center`` and
    ``cost_center`` are two fields, not one column named twice. The header is
    unescaped as the coercers do, so ``'=x`` and ``cf:=x`` are one field. On a
    subnet sheet ``custom_fields`` is such a field too: the subnet coercer
    passes it through only when the cell is a dict, which a CSV / XLSX cell
    never is (an address sheet drops that column instead)."""
    h = unescape_cell(header.strip())
    if _is_prefixed_custom_field(h):
        return "custom:" + h[len(CUSTOM_FIELD_PREFIX) :].strip()
    if addresses:
        norm = _norm_header(h)
        if norm in ADDRESS_COMPUTED_COLUMNS:
            return norm
        if norm in _ADDRESS_HEADER_ALIASES:
            return _ADDRESS_HEADER_ALIASES[norm]
        if norm in _KNOWN_ADDRESS_COLUMNS:
            return norm
    else:
        low = h.lower()
        if _norm_header(h) in SUBNET_COMPUTED_COLUMNS:
            return _norm_header(h)
        if low in _SUBNET_HEADER_ALIASES:
            return _SUBNET_HEADER_ALIASES[low]
        if low in _KNOWN_SUBNET_COLUMNS:
            return low
    return "custom:" + h


def _duplicate_headers(headers: list[str], where: str, addresses: bool) -> list[str]:
    """A message for each header that the importer would store under the same
    key as an earlier one in ``headers`` (#5617, #5711)."""
    first: dict[str, str] = {}
    reported: set[str] = set()
    out: list[str] = []
    for h in headers:
        if not h or not h.strip():
            continue
        ident = _header_identity(h, addresses)
        if ident not in first:
            first[ident] = h.strip()
        elif ident not in reported:
            reported.add(ident)
            # Name both spellings when they differ: "VLAN" beside "VLAN ID" holds
            # "VLAN" only once, so naming the first alone says nothing useful.
            if h.strip() == first[ident]:
                what = f"column '{first[ident]}' appears more than once"
            else:
                what = f"columns '{first[ident]}' and '{h.strip()}' are read as the same column"
            msg = (
                f"{where}: {what}; the importer cannot tell which one to read. "
                "Rename or remove one of them"
            )
            # The cf: hint only cures a collision with a built-in column; for two
            # spellings of one custom field it would point at another duplicate.
            if not ident.startswith("custom:"):
                msg += (
                    f" (a custom field that shares a built-in column's name is written "
                    f"as '{CUSTOM_FIELD_PREFIX}<name>', e.g. '{CUSTOM_FIELD_PREFIX}tags')"
                )
            out.append(msg)
    return out


def _coerce_tags(value: Any) -> Any:
    """A ``tags`` cell as a dict. CSV / XLSX carry the object as JSON text
    (what the exporter writes, #5381); JSON files already hold a dict. Anything
    else is returned as is, for the importer to reject with a row error."""
    if isinstance(value, str):
        try:
            parsed = json.loads(value)
        except ValueError:
            return value
        return parsed
    return value


_ADDRESS_COLUMN_KEYS = ("address", "ip", "ip_address")


def _norm_header(h: Any) -> str:
    """Canonicalise a header/key: lowercase + spaces → underscores. So ``IP``,
    ``ip`` and ``IP Address`` all collapse to a recognised column name. The
    row-coercers already normalise this way; detection + presence checks must
    match or a non-lowercase header silently imports zero rows (#504)."""
    return str(h).strip().lower().replace(" ", "_")


def _row_has_address(row: dict[str, Any]) -> bool:
    """True if any address column (case/space-insensitive) has a non-empty
    value — replaces exact-case ``row.get("ip")`` checks that missed ``IP``."""
    for raw_key, value in row.items():
        if raw_key is None:
            continue
        if _norm_header(raw_key) in _ADDRESS_COLUMN_KEYS and value not in (None, ""):
            return True
    return False


def _row_to_address(
    row: dict[str, Any], skipped: set[str] | None = None, *, unescape: bool = True
) -> dict[str, Any]:
    """Coerce a generic row dict into an IPAddress dict with custom_fields.

    Recognises ``address`` / ``ip`` / ``ip_address`` as the canonical
    address column so exports from other DDI tools map cleanly. A
    ``tags`` cell is decoded from JSON text (CSV / XLSX, #5381) or taken
    as is when already a dict; custom_fields are passed through
    unchanged when already dicts and preserved verbatim on pass-through
    exports from our own exporter. Unrecognised columns become ``custom_fields`` entries —
    same pattern as the subnet coercer — so a CSV like
    ``address,hostname,department,cost_center`` Just Works. Columns in
    ``ADDRESS_COMPUTED_COLUMNS`` are dropped, not stored (#4289).
    """
    out: dict[str, Any] = {}
    custom: dict[str, Any] = {}
    for raw_key, value in row.items():
        if raw_key is None:
            continue
        key = unescape_cell(raw_key.strip()) if unescape else raw_key.strip()
        if not key:
            continue
        norm = key.lower().replace(" ", "_")
        if value == "":
            value = None
        # Undo the export's formula escape (every value cell it writes) -- CSV
        # and XLSX only: the JSON export never adds it, so a JSON value such as
        # ``'-x`` is the operator's own text (#4448).
        if unescape:
            value = unescape_cell(value)
        if _is_prefixed_custom_field(key):
            custom[key[len(CUSTOM_FIELD_PREFIX) :].strip()] = value
        elif norm in ADDRESS_COMPUTED_COLUMNS:
            if skipped is not None:
                skipped.add(norm)
        elif norm in ("ip", "ip_address"):
            out["address"] = value
        elif norm == "mac":
            out["mac_address"] = value
        elif norm == "tags":
            out["tags"] = _coerce_tags(value)
        elif norm in _KNOWN_ADDRESS_COLUMNS:
            out[norm] = value
        elif norm in ("custom_fields", "customfields"):
            # Pass-through from our exporter — value is already a dict.
            if isinstance(value, dict):
                custom.update(value)
        else:
            custom[key] = value
    if custom:
        out["custom_fields"] = custom
    return out


def _csv_is_address_payload(headers: list[str]) -> bool:
    """Detect an address-upload CSV by header row.

    Subnet imports must have ``network``; address imports must have
    ``address`` / ``ip`` / ``ip_address``. When both are present (the
    ``network`` column wins and the row is treated as a subnet) — the
    two formats shouldn't mix in a single file.
    """
    norm = {_norm_header(h) for h in headers if h}
    if "network" in norm:
        return False
    return bool(set(_ADDRESS_COLUMN_KEYS) & norm)


def parse_csv(data: bytes) -> ParsedPayload:
    text = data.decode("utf-8-sig", errors="replace")
    # The shared reader handles \n, \r\n and a bare \r alike; a file saved
    # with classic Mac line endings answered 500 here (#1637). Anything else
    # the csv module refuses is the file's problem: a 422 with its reason,
    # as parse_json answers for JSON it cannot read.
    try:
        table = read_csv_table(text)
    except CSVReadError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        ) from exc
    payload = ParsedPayload()
    is_addresses = _csv_is_address_payload(table.fieldnames)
    payload.duplicate_headers = _duplicate_headers(table.fieldnames, "CSV header", is_addresses)
    for row in table.rows:
        if not any((v or "").strip() for v in row.values() if isinstance(v, str)):
            continue
        if is_addresses:
            if not _row_has_address(row):
                continue
            payload.addresses.append(_row_to_address(row, payload.skipped_columns))
        else:
            if not row.get("network") and not row.get("Network"):
                continue
            payload.subnets.append(_row_to_subnet(row, payload.skipped_columns))
    return payload


def parse_json(data: bytes) -> ParsedPayload:
    try:
        decoded = json.loads(data.decode("utf-8-sig"))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Invalid JSON payload: {exc}",
        ) from exc

    payload = ParsedPayload()
    if isinstance(decoded, list):
        # List form is ambiguous — sniff the first row for an address key
        # and route accordingly. Mixed lists aren't supported (don't do that).
        first = next((x for x in decoded if isinstance(x, dict)), None)
        is_addresses = first is not None and any(
            _norm_header(k) in _ADDRESS_COLUMN_KEYS for k in first.keys()
        )
        for item in decoded:
            if not isinstance(item, dict):
                continue
            if is_addresses:
                payload.addresses.append(
                    _row_to_address(item, payload.skipped_columns, unescape=False)
                )
            else:
                payload.subnets.append(
                    _row_to_subnet(item, payload.skipped_columns, unescape=False)
                )
        return payload

    if isinstance(decoded, dict):
        for key in ("spaces", "blocks", "subnets", "addresses"):
            items = decoded.get(key) or []
            if not isinstance(items, list):
                continue
            for item in items:
                if not isinstance(item, dict):
                    continue
                if key == "subnets":
                    payload.subnets.append(
                        _row_to_subnet(item, payload.skipped_columns, unescape=False)
                    )
                elif key == "addresses":
                    payload.addresses.append(
                        _row_to_address(item, payload.skipped_columns, unescape=False)
                    )
                else:
                    getattr(payload, key).append(dict(item))
        return payload

    raise HTTPException(
        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        detail="JSON payload must be a list of subnets or an object with "
        "spaces/blocks/subnets/addresses keys",
    )


def parse_xlsx(data: bytes) -> ParsedPayload:
    try:
        from openpyxl import load_workbook
    except ImportError as exc:  # pragma: no cover - runtime dep guard
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="openpyxl is required for XLSX import but is not installed",
        ) from exc

    # Same limits as the DNS spreadsheet import: the upload cap bounds the
    # compressed size only. Imported lazily (dns_io imports ipam_io.export).
    from app.services.dns_io.spreadsheet import (
        MAX_SHEET_ROWS,
        SpreadsheetError,
        check_xlsx_size,
    )

    try:
        check_xlsx_size(data)
    except SpreadsheetError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Invalid XLSX file: {exc}",
        ) from exc

    try:
        wb = load_workbook(io.BytesIO(data), read_only=True, data_only=True)
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Invalid XLSX file: {exc}",
        ) from exc

    payload = ParsedPayload()

    def _sheet_rows(
        sheet_name: str, addresses: bool, *, track: bool = True
    ) -> list[dict[str, Any]]:
        if sheet_name not in wb.sheetnames:
            return []
        ws = wb[sheet_name]
        rows = ws.iter_rows(values_only=True)
        try:
            header = next(rows)
        except StopIteration:
            return []
        headers = [str(h).strip() if h is not None else "" for h in header]
        if track:
            payload.duplicate_headers.extend(
                _duplicate_headers(headers, f"sheet '{sheet_name}' header", addresses)
            )
        out: list[dict[str, Any]] = []
        for n, raw in enumerate(rows, 1):
            if n > MAX_SHEET_ROWS:
                wb.close()
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                    detail=f"Invalid XLSX file: sheet {sheet_name!r} has more than "
                    f"{MAX_SHEET_ROWS} rows; split it or use CSV",
                )
            if raw is None or all(c is None or c == "" for c in raw):
                continue
            row = {headers[i]: raw[i] for i in range(min(len(headers), len(raw))) if headers[i]}
            out.append(row)
        return out

    # Primary sheet routing — a workbook with only an ``addresses`` sheet
    # (or ``subnets``) is the common shape for a per-resource upload; a
    # workbook with both sheets is our own exporter's output and all
    # sheets are loaded.
    if "subnets" in wb.sheetnames:
        for row in _sheet_rows("subnets", False):
            if not row.get("network") and not row.get("Network"):
                continue
            payload.subnets.append(_row_to_subnet(row, payload.skipped_columns))
    elif "addresses" not in wb.sheetnames and wb.sheetnames:
        # Single-sheet workbook with neither well-known name — sniff the
        # first row's headers to decide whether it's subnets or addresses.
        first_sheet = wb.sheetnames[0]
        ws = wb[first_sheet]
        headers_iter = ws.iter_rows(min_row=1, max_row=1, values_only=True)
        first_row = next(iter(headers_iter), ())
        headers_norm = {(_norm_header(h) if h is not None else "") for h in first_row}
        is_addresses = bool(set(_ADDRESS_COLUMN_KEYS) & headers_norm) and (
            "network" not in headers_norm
        )
        for row in _sheet_rows(first_sheet, is_addresses):
            if is_addresses:
                if not _row_has_address(row):
                    continue
                payload.addresses.append(_row_to_address(row, payload.skipped_columns))
            else:
                if not row.get("network") and not row.get("Network"):
                    continue
                payload.subnets.append(_row_to_subnet(row, payload.skipped_columns))

    if "addresses" in wb.sheetnames:
        for row in _sheet_rows("addresses", True):
            if not _row_has_address(row):
                continue
            payload.addresses.append(_row_to_address(row, payload.skipped_columns))

    for key in ("spaces", "blocks"):
        for row in _sheet_rows(key, False, track=False):
            getattr(payload, key).append(dict(row))

    wb.close()
    return payload


def parse_payload(data: bytes, filename: str, content_type: str | None) -> ParsedPayload:
    """Dispatch to the format parser based on the file extension / MIME type."""
    name = (filename or "").lower()
    ctype = (content_type or "").lower()
    if name.endswith(".csv") or "csv" in ctype:
        return parse_csv(data)
    if name.endswith(".json") or "json" in ctype:
        return parse_json(data)
    if name.endswith(".xlsx") or "spreadsheetml" in ctype or "officedocument" in ctype:
        return parse_xlsx(data)
    raise HTTPException(
        status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
        detail=f"Unsupported import format: {filename or content_type or 'unknown'}. "
        "Use CSV, JSON, or XLSX.",
    )
