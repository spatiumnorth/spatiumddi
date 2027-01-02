"""The Copilot's backup history holds the restores that failed (#7412)."""

from __future__ import annotations

from types import SimpleNamespace

from sqlalchemy.ext.asyncio import AsyncSession

from app.models.audit import AuditLog
from app.services.ai.tools import backup


async def test_a_failed_restore_is_listed_without_a_filter(db_session: AsyncSession) -> None:
    db_session.add(
        AuditLog(
            user_display_name="admin",
            auth_source="local",
            action="backup_restore_failed",
            resource_type="platform",
            resource_id="backup",
            resource_display="archive.zip",
            result="failure",
        )
    )
    await db_session.commit()
    got = await backup.find_backup_audit_history(
        db_session, SimpleNamespace(is_superadmin=True), backup.FindBackupAuditHistoryArgs()
    )
    assert "backup_restore_failed" in str(got)
