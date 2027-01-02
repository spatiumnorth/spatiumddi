"""A full restore locks every table, index and constraint in one transaction, and
PostgreSQL has room for a fixed number of locks (#7648)."""

# The fixtures are imported from the neighbouring test modules.
# ruff: noqa: F811

from __future__ import annotations

import re
import shutil
from pathlib import Path
from typing import Any

import pytest

from app.services.backup import restore
from tests.test_restore_archive_script import _replay, _url, marker  # noqa: F401
from tests.test_restore_clears_newer_schema import _pg_dump

pytestmark = pytest.mark.skipif(
    not all(shutil.which(tool) for tool in ("pg_dump", "pg_restore", "psql")),
    reason="needs the PostgreSQL client",
)

# What the shipped files set, and the fewest connections the chart derives for
# its own PostgreSQL (one api and one worker). Their product is the number of
# locks PostgreSQL promises.
_SHIPPED_LOCKS_PER_TRANSACTION = 256
_FEWEST_CONNECTIONS = 59

_COUNT = (
    "DO $$ BEGIN RAISE WARNING 'locks held: %', "
    "(SELECT count(*) FROM pg_catalog.pg_locks WHERE pid = pg_catalog.pg_backend_pid()); END $$;\n"
)


async def test_a_full_restore_fits_the_smallest_install(
    db_session: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Raise the shipped setting when this fails: a restore must not."""
    await db_session.commit()
    dump = tmp_path / "dump"
    await _pg_dump(_url().rsplit("/", 1)[-1], dump, "custom")
    said: list[str] = []
    real = restore._replay_clean

    async def counting(*args: Any, postlude: str = "", **kw: Any) -> str:
        said.append(await real(*args, postlude=postlude + _COUNT, **kw))
        return said[-1]

    monkeypatch.setattr(restore, "_replay_clean", counting)
    await restore._run_pg_restore(dump, _url())
    held = int(re.findall(r"locks held: (\d+)", said[0])[-1])
    assert held > 5000, "it did not count the restore's own locks"
    assert held < _SHIPPED_LOCKS_PER_TRANSACTION * _FEWEST_CONNECTIONS


async def test_a_restore_out_of_locks_names_the_setting(marker) -> None:
    with pytest.raises(restore.BackupRestoreError) as exc:
        await _replay(
            "DO $$ BEGIN RAISE EXCEPTION 'plus de mémoire partagée' USING ERRCODE = '53200', "
            "HINT = 'You might need to increase max_locks_per_transaction.'; END $$;\n"
        )
    assert "Set max_locks_per_transaction to 256" in str(exc.value)
    assert str(exc.value).endswith("nothing was applied")
    assert "max_locks_per_transaction" in exc.value.audit_reason
