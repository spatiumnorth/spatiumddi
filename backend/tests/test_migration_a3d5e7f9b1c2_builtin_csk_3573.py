"""#3573 — the built-in ``default`` policy reads as the CSK it is (#5636)."""

from __future__ import annotations

import importlib.util
from pathlib import Path

from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dns import DNSSECPolicy

_PATH = (
    Path(__file__).resolve().parents[1]
    / "alembic"
    / "versions"
    / "a3d5e7f9b1c2_dnssec_policy_knobs.py"
)


async def test_only_the_builtin_default_becomes_csk(db_session: AsyncSession) -> None:
    db_session.add_all(
        [
            DNSSECPolicy(name="default", is_builtin=True),
            DNSSECPolicy(name="custom", is_builtin=False),
        ]
    )
    await db_session.flush()

    spec = importlib.util.spec_from_file_location("mig3573", _PATH)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    await db_session.execute(text(mod._BUILTIN_DEFAULT_IS_CSK))

    rows = await db_session.execute(select(DNSSECPolicy.name, DNSSECPolicy.key_mode))
    assert dict(rows.tuples().all()) == {"default": "csk", "custom": "split"}
