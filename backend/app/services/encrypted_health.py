"""Which stored secrets cannot be decrypted with this install's keys (#5169).

Walks the backup rewrap catalogue (``ENCRYPTED_COLUMNS``) and counts, per
``table.column``, the rows ``decrypt_str`` refuses. Counts only: no value, no
key, no row id leaves this module.
"""

from __future__ import annotations

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.crypto import decrypt_str
from app.services.backup.rewrap import ENCRYPTED_COLUMNS


async def undecryptable_secrets(db: AsyncSession) -> list[dict[str, object]]:
    """``[{"column": "table.column", "unreadable": n, "total": m}]``, only for
    columns with at least one unreadable row."""
    out: list[dict[str, object]] = []
    for table, _pk, col in ENCRYPTED_COLUMNS:
        total = bad = 0
        result = await db.execute(
            text(f"SELECT {col} FROM {table} WHERE {col} IS NOT NULL")  # noqa: S608
        )
        for (value,) in result:
            raw = bytes(value)
            if not raw:
                continue  # blanked by the diagnostic scrub, not a key problem
            total += 1
            try:
                decrypt_str(raw)
            except ValueError:
                bad += 1
        if bad:
            out.append(
                {"column": f"{table.strip(chr(34))}.{col}", "unreadable": bad, "total": total}
            )
    return out
