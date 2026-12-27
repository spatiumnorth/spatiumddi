"""How PostgreSQL plans a free-text address search (#6821)."""

from __future__ import annotations

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession


async def plan_for_the_search_term(db: AsyncSession) -> None:
    """Plan the rest of this transaction for the values it really sends.

    After five runs of a prepared statement PostgreSQL may switch to one plan
    for every term. With the trigram indexes that plan reads them even for a
    term nearly every address matches, or one too short for them: measured on
    300,000 addresses, such a search took up to 1.5 s instead of 0.3 s.
    """
    await db.execute(text("SET LOCAL plan_cache_mode = force_custom_plan"))
