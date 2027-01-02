"""The audit row for a restore that did not complete.

A completed restore is recorded by its endpoint. One that fails or is refused
after the archive was fetched or uploaded is recorded here: who asked, which
archive (name, size, SHA-256), from where, and why in short.

The reason never quotes the replay's output: ``psql`` repeats lines of the
archive, which hold the install's rows.
"""

from __future__ import annotations

import asyncio
import hashlib
import uuid

import structlog
from fastapi import HTTPException

from app.db import AsyncSessionLocal
from app.models.audit import AuditLog

logger = structlog.get_logger(__name__)

_REASON_LIMIT = 300

# Waits before the further attempts at a row that could not be written: what the
# failed restore left running on the server can hold ``audit_log`` for a while.
_RETRY_DELAYS_SECONDS: tuple[float, ...] = (10, 30, 60, 120, 240)
_retries: set[asyncio.Task[None]] = set()


def short_reason(exc: BaseException) -> str:
    """What the audit row says about ``exc``.

    A restore error that carries replay output also carries an
    ``audit_reason`` without it. Anything unexpected is named by its type.
    """
    from app.services.backup import (  # noqa: PLC0415
        BackupArchiveError,
        BackupCryptoError,
        BackupRestoreError,
    )

    reason = getattr(exc, "audit_reason", None)
    if reason is None and isinstance(exc, HTTPException):
        reason = str(exc.detail)
    if reason is None:
        if isinstance(exc, (BackupArchiveError, BackupCryptoError, BackupRestoreError)):
            reason = str(exc)
        else:
            reason = f"the restore ended unexpectedly ({type(exc).__name__})"
    return reason[:_REASON_LIMIT]


async def record_failed_restore(
    exc: BaseException,
    *,
    user_id: uuid.UUID,
    username: str,
    auth_source: str,
    resource_type: str,
    resource_id: str,
    resource_display: str,
    source: str,
    filename: str,
    archive_bytes: bytes,
) -> None:
    """Write the row on a session of its own, after the replay has rolled back.

    The caller has rolled its own session back first: the insert takes the
    audit chain's lock, and must not wait behind row locks of this request.
    A row that cannot be written is logged, tried again behind the answer,
    and never replaces ``exc``.
    """
    digest = await asyncio.to_thread(lambda: hashlib.sha256(archive_bytes).hexdigest())
    reason = short_reason(exc)
    fields = {
        "source": source,
        "filename": filename,
        "size_bytes": len(archive_bytes),
        "sha256": digest,
    }
    # The safety dump the restore wrote before it started, if it got that far.
    dump = getattr(exc, "pre_restore_path", None)
    if dump:
        fields["pre_restore_safety_path"] = dump
    logger.warning("backup_restore_not_completed", user=username, reason=reason, **fields)

    async def write() -> bool:
        try:
            async with AsyncSessionLocal() as db:
                db.add(
                    AuditLog(
                        action="backup_restore_failed",
                        resource_type=resource_type,
                        resource_id=resource_id,
                        resource_display=resource_display,
                        user_id=user_id,
                        user_display_name=username,
                        auth_source=auth_source,
                        result="failure",
                        error_detail=reason,
                        new_value=fields,
                    )
                )
                await db.commit()
        except Exception as audit_exc:  # noqa: BLE001 — the restore's own error wins
            logger.error("backup_restore_not_completed_unaudited", error=type(audit_exc).__name__)
            return False
        return True

    async def try_again() -> None:
        for delay in _RETRY_DELAYS_SECONDS:
            await asyncio.sleep(delay)
            if await write():
                return

    if not await write():
        task = asyncio.create_task(try_again())
        _retries.add(task)
        task.add_done_callback(_retries.discard)
