"""How PostgreSQL plans a free-text address search (#6821)."""

from __future__ import annotations

import uuid
from collections.abc import Collection

from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.ipam import IPSpace


async def plan_for_the_search_term(db: AsyncSession) -> None:
    """Plan the rest of this transaction for the values it really sends.

    After five runs of a prepared statement PostgreSQL may switch to one plan
    for every term. With the trigram indexes that plan reads them even for a
    term nearly every address matches, or one too short for them: measured on
    300,000 addresses, such a search took up to 1.5 s instead of 0.3 s.
    """
    await db.execute(text("SET LOCAL plan_cache_mode = force_custom_plan"))


async def space_names_by_id(
    db: AsyncSession, space_ids: Collection[uuid.UUID]
) -> dict[uuid.UUID, str]:
    """The names for one page of results, read beside the search and not joined
    into it, so the search's plan does not depend on ``ip_space``."""
    if not space_ids:
        return {}
    rows = await db.execute(select(IPSpace.id, IPSpace.name).where(IPSpace.id.in_(space_ids)))
    return {space_id: name for space_id, name in rows}
