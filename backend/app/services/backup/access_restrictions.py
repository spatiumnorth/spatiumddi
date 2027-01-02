"""A restore must not shut out the person restoring (#7376).

A full restore, or one with the Platform settings section, brings back the
archive's Web UI and SSH source restrictions, and the nodes apply them at
their next heartbeat. The settings pages check the caller's address before
they save either list; this is the same check for a restore. A restriction of
the archive's that would not admit the address restoring, where the install's
own does, is not applied: the install keeps its own, and the outcome says so.
Setting the archive's list afterwards goes through the guarded settings page.

Nodes are not handed either list while the restore lock is held, so putting
the install's own back before the lock is released is soon enough.
"""

from __future__ import annotations

import asyncio
import json
import re
import tempfile
from pathlib import Path
from typing import Any

import asyncpg
import structlog

from app.services.appliance.access import SSH, WEB_UI, Door, effective_doors
from app.services.backup.archive import (
    _copy_unescape,
    extract_archive_members,
    manifest_encrypted,
)

logger = structlog.get_logger(__name__)

_LISTS = ("web_ui_allowed_cidrs", "ssh_allowed_source_networks")
_COLUMNS = (*_LISTS, "ssh_lockdown")
_NAMES = {WEB_UI: "Web UI", SSH: "SSH"}
_WHERE = {
    WEB_UI: "Appliance → Firewall → Web UI access",
    SSH: "Appliance → Fleet → Services → SSH",
}


def _values(row: dict[str, Any] | None) -> dict[str, Any]:
    """The restriction columns of a ``platform_settings`` row. A missing row or
    column is the default: unrestricted."""
    row = row or {}
    return {
        "web_ui_allowed_cidrs": list(row.get("web_ui_allowed_cidrs") or []),
        "ssh_allowed_source_networks": list(row.get("ssh_allowed_source_networks") or []),
        "ssh_lockdown": bool(row.get("ssh_lockdown")),
    }


def _doors(values: dict[str, Any], address: str | None) -> tuple[Door, ...]:
    return effective_doors(
        None,
        address,
        web_ui_cidrs=values["web_ui_allowed_cidrs"],
        ssh_lockdown=values["ssh_lockdown"],
        ssh_cidrs=values["ssh_allowed_source_networks"],
    ).doors


def closed_doors(
    current: dict[str, Any], restored: dict[str, Any], address: str | None
) -> list[tuple[Door, Door]]:
    """(current, restored) for each way in that admits ``address`` now and
    would not after the restore."""
    return [
        (now, then)
        for now, then in zip(_doors(current, address), _doors(restored, address), strict=True)
        if now.admits and not then.admits
    ]


def _describe(door: Door) -> str:
    return ", ".join(door.allowed_cidrs) if door.restricted else "open to any source"


def _dsn(db_url: str) -> str:
    return db_url.replace("postgresql+asyncpg://", "postgresql://", 1)


async def read(db_url: str) -> dict[str, Any]:
    """The restrictions now in the database. ``to_jsonb``: a restored schema
    can be older than a column."""
    conn = await asyncpg.connect(dsn=_dsn(db_url), timeout=5, command_timeout=30)
    try:
        if await conn.fetchval("SELECT to_regclass('public.platform_settings')") is None:
            return _values(None)
        raw = await conn.fetchval("SELECT to_jsonb(p)::text FROM platform_settings p WHERE id = 1")
    finally:
        await conn.close()
    return _values(json.loads(raw) if raw else None)


async def keep_restorer_in(db_url: str, before: dict[str, Any], address: str | None) -> list[str]:
    """After the replay: put back each restriction of ``before`` whose restored
    replacement would shut ``address`` out. Returns the outcome's warnings."""
    closed = closed_doors(before, await read(db_url), address)
    if not closed:
        return []
    columns: list[str] = []
    for now, _ in closed:
        columns += (
            ["web_ui_allowed_cidrs"]
            if now.name == WEB_UI
            else ["ssh_allowed_source_networks", "ssh_lockdown"]
        )
    assignments = ", ".join(
        f"{c} = ${i}::{'boolean' if c == 'ssh_lockdown' else 'text::jsonb'}"
        for i, c in enumerate(columns, 1)
    )
    args = [before[c] if c == "ssh_lockdown" else json.dumps(before[c]) for c in columns]
    conn = await asyncpg.connect(dsn=_dsn(db_url), timeout=5, command_timeout=30)
    try:
        await conn.execute(
            f"UPDATE platform_settings SET {assignments} WHERE id = 1",  # noqa: S608
            *args,
        )
    finally:
        await conn.close()
    logger.warning(
        "backup_restore_access_restriction_kept",
        doors=[now.name for now, _ in closed],
        address=address,
    )
    return [
        f"The archive's {_NAMES[now.name]} source restriction ({_describe(then)}) does not "
        f"include the address you restored from ({address or 'unknown'}), so it was not "
        f"applied: this install kept its own ({_describe(now)}). To apply the archive's "
        f"list, set it under {_WHERE[now.name]}, which checks your address first."
        for now, then in closed
    ]


# ── Before the restore ──────────────────────────────────────────────


# The table's COPY block, identifiers quoted or not.
_COPY_BLOCK = re.compile(
    rb'^COPY "?public"?\."?platform_settings"? \(([^)]*)\) FROM stdin;\n([^\n]*)$', re.M
)


def _row_from_script(script: bytes) -> dict[str, Any] | None:
    """The three columns of the ``platform_settings`` row in a ``pg_dump`` SQL
    script, or None when it carries no such row."""
    block = _COPY_BLOCK.search(script)
    if block is None or block[2] == b"\\.":
        return None
    names = [n.strip().strip('"') for n in block[1].decode().split(",")]
    row: dict[str, Any] = {}
    for name, value in zip(names, block[2].decode().split("\t"), strict=True):
        if name not in _COLUMNS or value == "\\N":
            continue
        row[name] = value == "t" if name == "ssh_lockdown" else json.loads(_copy_unescape(value))
    return row


async def _archive_values(dump: bytes, dump_format: str) -> dict[str, Any] | None:
    if dump_format != "custom":
        row = await asyncio.to_thread(_row_from_script, dump)
    else:
        with tempfile.TemporaryDirectory(prefix="spatium-preview-") as tmp:
            path = Path(tmp) / "database.dump"
            path.write_bytes(dump)
            # Script mode: it never connects to a database.
            process = await asyncio.create_subprocess_exec(
                "pg_restore",
                "--data-only",
                "--table=platform_settings",
                "--file=-",
                str(path),
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            script, errors = await process.communicate()
        if process.returncode != 0:
            raise OSError(errors.decode(errors="replace")[:500])
        row = _row_from_script(script)
    return None if row is None else _values(row)


async def preview_warnings(archive_bytes: bytes, current: Any, address: str | None) -> list[str]:
    """What the manifest preview says, before anything is restored, about the
    archive's restrictions. ``current`` is the install's settings row."""
    try:
        manifest, dump, dump_format, _ = extract_archive_members(archive_bytes)
        if manifest_encrypted(manifest):
            # The preview has no passphrase, so it cannot look (#1362). The
            # restore itself does, and keeps this install's own restriction.
            return [
                "This archive's database is encrypted, so its Web UI and SSH source "
                "restrictions cannot be checked before the restore. One that does not "
                "include your address is not applied, and the restore's result says so."
            ]
        restored = await _archive_values(dump, dump_format)
    except Exception as exc:  # noqa: BLE001 — the preview never fails for this
        logger.warning("backup_preview_access_restrictions_unreadable", error=str(exc))
        return []
    if restored is None:
        return []
    now_values = _values({c: getattr(current, c, None) for c in _COLUMNS})
    return [
        f"This archive's {_NAMES[now.name]} source restriction ({_describe(then)}) does not "
        f"include your address ({address or 'unknown'}). A restore from here will not apply "
        f"it: this install keeps its own ({_describe(now)})."
        for now, then in closed_doors(now_values, restored, address)
    ]
