"""Which stored secrets cannot be decrypted with this install's keys (#5169).

Walks the backup rewrap catalogue (``ENCRYPTED_COLUMNS``) and counts, per
``table.column``, the rows ``decrypt_str`` refuses. Counts only: no value, no
key, no row id leaves this module.

Each column is checked on at most ``SAMPLE_LIMIT`` rows per call, so the cost
stays bounded on an install with many encrypted rows; a column cut short says
so (``truncated``), and its counts are then a lower bound.
"""

from __future__ import annotations

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.crypto import decrypt_str
from app.services.backup.rewrap import ENCRYPTED_COLUMNS

SAMPLE_LIMIT = 2000


async def undecryptable_secrets(
    db: AsyncSession, *, limit: int = SAMPLE_LIMIT
) -> list[dict[str, object]]:
    """``[{"column": "table.column", "unreadable": n, "total": m, "truncated":
    bool}]``, only for columns with at least one unreadable row. ``total`` is
    the number of rows checked (at most ``limit``)."""
    out: list[dict[str, object]] = []
    for table, _pk, col in ENCRYPTED_COLUMNS:
        total = bad = 0
        result = await db.execute(
            text(f"SELECT {col} FROM {table} WHERE {col} IS NOT NULL LIMIT :n"),  # noqa: S608
            {"n": limit + 1},
        )
        rows = result.all()
        truncated = len(rows) > limit
        for (value,) in rows[:limit]:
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
                {
                    "column": f"{table.strip(chr(34))}.{col}",
                    "unreadable": bad,
                    "total": total,
                    "truncated": truncated,
                }
            )
    return out
