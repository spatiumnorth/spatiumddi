"""A drill replays an archive's SQL under an account made for that drill.

The dump is data from a destination: it can say anything. These tests run
the real drill (real role, database and ``psql``) over dumps written by hand,
and look at what the live database and the machine have afterwards.
"""

from __future__ import annotations

import asyncio
import time
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from app.config import settings
from app.models.backup import BackupTarget, RestoreDrill
from app.services.backup import drill as drill_mod
from app.services.backup import drill_account, restore
from app.services.backup.archive import _pg_env_from_url, _pg_subprocess_env
from app.services.backup.psql_script import restricted_script

LIVE_URL = str(settings.database_url)


async def _sql(*statements: str, url: str = LIVE_URL) -> list[Any]:
    """Run each statement on its own, outside a transaction; rows of the last."""
    engine = create_async_engine(url, poolclass=NullPool, isolation_level="AUTOCOMMIT")
    try:
        async with engine.connect() as conn:
            rows: list[Any] = []
            for statement in statements:
                result = await conn.exec_driver_sql(statement)
                rows = [tuple(r) for r in result.fetchall()] if result.returns_rows else []
            return rows
    finally:
        await engine.dispose()


async def _leftovers(name: str) -> tuple[bool, bool]:
    """Whether the database and the role of ``name`` are still there."""
    row = (
        await _sql(
            f"SELECT EXISTS (SELECT 1 FROM pg_database WHERE datname = '{name}'), "
            f"EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{name}')"
        )
    )[0]
    return row[0], row[1]


@pytest.fixture
async def live_marker() -> Any:
    """A table in the live database that no drill may write to."""
    table = f"drill_marker_{uuid.uuid4().hex[:8]}"
    await _sql(f"CREATE TABLE {table} (v text)")
    try:
        yield table
    finally:
        await _sql(f"DROP TABLE {table}")


async def _drill(
    monkeypatch, dump: bytes, *, live_url: str = LIVE_URL, dump_format: str = "plain"
) -> Any:
    """The whole drill over ``dump``; only the destination and the passphrase
    are stand-ins."""

    class _Driver:
        async def list_archives(self, *, config: dict[str, Any]) -> list[Any]:
            from app.services.backup.targets.base import ArchiveListing

            return [
                ArchiveListing(
                    filename="spatiumddi-backup-x.zip", size_bytes=10, created_at=datetime.now(UTC)
                )
            ]

        async def download(self, **_kw: Any) -> bytes:
            return b"zip"

    monkeypatch.setattr(drill_mod, "get_destination", lambda _kind: _Driver())
    monkeypatch.setattr(drill_mod, "decrypt_config_secrets", lambda _d, c: c)
    monkeypatch.setattr(drill_mod, "decrypt_str", lambda _b: "passphrase")
    monkeypatch.setattr(drill_mod, "decrypt_secrets", lambda _b, passphrase: {"k": "v"})
    monkeypatch.setattr(
        drill_mod,
        "extract_archive_members",
        lambda _b: ({"format_version": 2}, dump, dump_format, b"enc"),
    )
    target = BackupTarget(name="t", kind="local_volume", config={}, passphrase_encrypted=b"x")
    return await drill_mod._execute(target, live_db_url=live_url)


def _check(outcome: Any, name: str) -> Any:
    return next(a for a in outcome.assertions if a.name == name)


@pytest.mark.parametrize(
    "line",
    [
        "\\! touch {file}",
        "\\o |touch {file}\nSELECT 1;",
        "\\copy (SELECT 1) TO PROGRAM 'touch {file}'",
        "\\connect {db}\nINSERT INTO {table} VALUES ('row');",
    ],
)
async def test_a_backslash_command_in_a_dump_does_nothing(
    monkeypatch, tmp_path: Path, live_marker: str, line: str
) -> None:
    marker = tmp_path / "marker"
    dump = line.format(file=marker, db=make_url(LIVE_URL).database, table=live_marker)

    outcome = await _drill(monkeypatch, dump.encode())

    assert outcome.state == "failed", outcome.error
    assert "restricted" in _check(outcome, "dump_replays_cleanly").detail
    assert not marker.exists()
    assert await _sql(f"SELECT count(*) FROM {live_marker}") == [(0,)]
    assert await _leftovers(outcome.scratch_db) == (False, False)


async def test_the_dump_and_the_checks_run_as_the_drills_own_account(monkeypatch) -> None:
    """A view answers with whoever selects from it, so the revision the check
    reports names the account that replayed and the account that checked."""
    dump = (
        b"CREATE TABLE who AS SELECT current_user::text AS u;\n"
        b"CREATE VIEW alembic_version AS SELECT "
        b"(SELECT u FROM who) || ' ' || current_user AS version_num;\n"
    )

    outcome = await _drill(monkeypatch, dump)

    name = outcome.scratch_db
    assert f"restored at {name} {name}" in _check(outcome, "alembic_version_present").detail
    assert await _leftovers(name) == (False, False)


async def _custom_dump(tmp_path: Path, *statements: str) -> bytes:
    """A custom-format archive of a database made by ``statements``."""
    db = f"drill_source_{uuid.uuid4().hex[:8]}"
    await _sql(f"CREATE DATABASE {db}")
    try:
        url = make_url(LIVE_URL).set(database=db)
        await _sql(*statements, url=url.render_as_string(hide_password=False))
        env, _ = _pg_env_from_url(url.render_as_string(hide_password=False))
        out = tmp_path / "database.dump"
        proc = await asyncio.create_subprocess_exec(
            "pg_dump", "--format=custom", f"--file={out}", env=_pg_subprocess_env(env)
        )
        assert await proc.wait() == 0
        return out.read_bytes()
    finally:
        await _sql(f"DROP DATABASE {db} WITH (FORCE)")


_CAN_LOG_IN = "SELECT rolcanlogin::text FROM pg_roles WHERE rolname = current_user"


@pytest.mark.parametrize("dump_format", ["plain", "custom"])
async def test_nobody_can_log_in_as_the_account_while_the_archives_sql_runs(
    monkeypatch, tmp_path: Path, dump_format: str
) -> None:
    """A table answers for the replay and a view over it for the checks: both
    must find their own account unable to log in."""
    statements = (
        f"CREATE TABLE replayed AS {_CAN_LOG_IN}",
        "CREATE VIEW alembic_version AS SELECT "
        f"(SELECT rolcanlogin FROM replayed) || ' ' || ({_CAN_LOG_IN}) AS version_num",
    )
    if dump_format == "plain":
        dump = ";\n".join(statements).encode() + b";\n"
    else:
        # ``pg_dump`` carries a table's rows, not the query that made them, so
        # the replay-time answer comes from a materialized view.
        dump = await _custom_dump(
            tmp_path, statements[0].replace("TABLE", "MATERIALIZED VIEW"), statements[1]
        )

    outcome = await _drill(monkeypatch, dump, dump_format=dump_format)

    assert _check(outcome, "dump_replays_cleanly").status == "pass", outcome.assertions
    assert "restored at false false" in _check(outcome, "alembic_version_present").detail
    assert await _leftovers(outcome.scratch_db) == (False, False)


async def test_a_database_the_dump_marks_a_template_is_still_dropped(monkeypatch) -> None:
    dump = (
        b"DO $$ BEGIN EXECUTE format('ALTER DATABASE %I IS_TEMPLATE true', "
        b"current_database()); END $$;\n"
    )

    outcome = await _drill(monkeypatch, dump)

    assert _check(outcome, "dump_replays_cleanly").status == "pass", outcome.assertions
    assert await _leftovers(outcome.scratch_db) == (False, False)


@pytest.mark.parametrize(
    "statement",
    [
        "ALTER ROLE {live} SET application_name TO 'marker';",
        "SET ROLE {live};",
        "ALTER DATABASE {db} SET application_name TO 'marker';",
        "COPY (SELECT 1) TO PROGRAM 'true';",
        "SELECT pg_read_file('PG_VERSION');",
        "CREATE ROLE drill_marker_role;",
    ],
)
async def test_sql_in_a_dump_cannot_reach_past_the_scratch_database(
    monkeypatch, statement: str
) -> None:
    url = make_url(LIVE_URL)
    settings_sql = (
        "SELECT setrole::text, setdatabase::text, setconfig::text "
        "FROM pg_db_role_setting ORDER BY 1, 2"
    )
    before = await _sql(settings_sql)

    outcome = await _drill(
        monkeypatch, statement.format(live=url.username, db=url.database).encode()
    )

    assert outcome.state == "failed", outcome.error
    assert _check(outcome, "dump_replays_cleanly").status == "fail"
    assert await _sql(settings_sql) == before


async def test_a_statement_the_dump_leaves_running_ends_with_the_drill(monkeypatch) -> None:
    monkeypatch.setattr(drill_mod, "_REPLAY_TIMEOUT_SECONDS", 2)

    outcome = await _drill(monkeypatch, b"SELECT pg_sleep(600);\n")

    assert outcome.state == "failed", outcome.error
    assert "timeout" in _check(outcome, "dump_replays_cleanly").detail
    name = outcome.scratch_db
    assert await _leftovers(name) == (False, False)
    assert await _sql(f"SELECT count(*) FROM pg_stat_activity WHERE usename = '{name}'") == [(0,)]


async def test_the_drills_account_has_no_data_in_the_live_database() -> None:
    """PUBLIC may connect to the live database, so the account could log in to
    it; it must find no table it can read and nothing that runs as its owner."""
    name = drill_mod._scratch_db_name("x")
    url = await drill_mod._create_drill_account(name, live_db_url=LIVE_URL)
    try:
        readable = await _sql(
            "SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
            "WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p', 'v', 'm', 'S') "
            "AND has_table_privilege(c.oid, 'SELECT')",
            url=url,
        )
        definer = await _sql(
            "SELECT p.proname FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace "
            "WHERE p.prosecdef AND n.nspname NOT IN ('pg_catalog', 'information_schema')",
            url=url,
        )
        assert readable == [] and definer == []
    finally:
        assert await drill_mod._drop_drill_account(name, live_db_url=LIVE_URL)


# ── who can make the account ──────────────────────────────────────────


@pytest.fixture
async def app_role() -> Any:
    """A live role that is not a superuser; the test sets its rights."""
    name = f"drill_app_{uuid.uuid4().hex[:8]}"
    await _sql(f"CREATE ROLE {name} LOGIN PASSWORD 'pw'")
    url = make_url(LIVE_URL).set(username=name, password="pw")
    try:
        yield name, url.render_as_string(hide_password=False)
    finally:
        await _sql(f"DROP ROLE {name}")


@pytest.mark.parametrize("appliance", [False, True])
async def test_without_the_rights_the_drill_does_not_run(
    monkeypatch, app_role: tuple[str, str], appliance: bool
) -> None:
    role, url = app_role
    await _sql(f"ALTER ROLE {role} CREATEDB")
    monkeypatch.setattr(settings, "appliance_mode", appliance)

    outcome = await _drill(monkeypatch, b"SELECT 1;\n", live_url=url)

    assert outcome.state == drill_mod.CANNOT_DRILL
    assert outcome.scratch_db is None and outcome.assertions == []
    assert outcome.error.startswith(drill_account.REFUSAL_PREFIX)
    # An appliance grants this by itself; its operator is not given SQL.
    assert (f'ALTER ROLE "{role}" CREATEDB CREATEROLE;' in outcome.error) is not appliance


def test_before_postgres_16_only_a_superuser_drills() -> None:
    old = {"createdb": True, "createrole": True, "version": 150006, "role": "app"}
    assert "superuser" in (drill_account.refusal_reason(superuser=False, **old) or "")
    assert drill_account.refusal_reason(superuser=True, **old) is None


async def test_a_role_with_createdb_and_createrole_drills(
    monkeypatch, app_role: tuple[str, str]
) -> None:
    role, url = app_role
    await _sql(f"ALTER ROLE {role} CREATEDB CREATEROLE")

    outcome = await _drill(
        monkeypatch,
        b"CREATE TABLE alembic_version AS SELECT 'x'::text AS version_num;\n",
        live_url=url,
    )

    assert _check(outcome, "dump_replays_cleanly").status == "pass"
    assert await _leftovers(outcome.scratch_db) == (False, False)


async def test_readiness_is_unverified_while_the_drill_is_refused(
    db_session: AsyncSession,
) -> None:
    target = BackupTarget(name="t", kind="local_volume", config={}, passphrase_encrypted=b"x")
    db_session.add(target)
    await db_session.flush()
    now = datetime.now(UTC)
    reason = drill_account.login_refusal("no entry")

    async def _add(state: str, minutes: int, error: str | None = None) -> None:
        db_session.add(
            RestoreDrill(
                target_id=target.id,
                state=state,
                triggered_by="schedule",
                error=error,
                started_at=now + timedelta(minutes=minutes),
                finished_at=now + timedelta(minutes=minutes),
            )
        )
        await db_session.flush()

    async def _ready() -> dict[str, Any]:
        return (await drill_mod.compute_drill_readiness(db_session))[0]

    await _add("passed", -3)
    await _add("cannot_drill", -2, reason)
    row = await _ready()
    assert row["verified"] is False and row["undrillable_reason"] == reason

    await _add("passed", -1)
    row = await _ready()
    assert row["verified"] is True and row["undrillable_reason"] is None


# ── what a killed drill leaves ────────────────────────────────────────


def _old_name(age: int) -> str:
    return f"{drill_mod.SCRATCH_DB_PREFIX}{int(time.time()) - age}_{uuid.uuid4().hex[:12]}"


# The reapers of the tests in other xdist workers work on the same server, and take
# any old drill name they find, these included.


async def _lock_of(name: str) -> tuple[Any, Any]:
    """The lock a drill holds on ``name``; no reaper touches it meanwhile."""
    return await drill_mod._acquire_scratch_lock(name, live_db_url=LIVE_URL)


async def _settled(name: str) -> None:
    """Wait for a reaper of another worker that has ``name`` now: our own then
    skipped it, and it may be half dropped."""
    await drill_mod._close_maintenance(*await _lock_of(name))


async def test_the_reaper_drops_a_role_left_without_its_database() -> None:
    name = _old_name(drill_mod._REAP_GRACE_SECONDS + 60)
    await drill_mod._create_drill_account(name, live_db_url=LIVE_URL)

    await drill_mod.reap_orphaned_scratch_dbs(live_db_url=LIVE_URL)
    await _settled(name)

    assert await _leftovers(name) == (False, False)


async def test_a_role_that_left_something_in_the_live_database_is_still_dropped() -> None:
    """A large object needs no grant, and a role that owns one cannot be
    dropped, so it would stay and reach the next backup."""
    name = _old_name(0)
    url = await drill_mod._create_drill_account(name, live_db_url=LIVE_URL)
    await _sql("SELECT lo_create(0)", url=url)

    assert await drill_mod._drop_drill_account(name, live_db_url=LIVE_URL)

    assert await _leftovers(name) == (False, False)


@pytest.mark.parametrize("past_the_limit", [False, True])
async def test_the_reaper_ends_a_statement_only_past_the_replay_limit(
    past_the_limit: bool,
) -> None:
    """A killed worker leaves its statement running on the server, and so a
    backend on the scratch database."""
    age = drill_mod._REPLAY_TIMEOUT_SECONDS if past_the_limit else drill_mod._REAP_GRACE_SECONDS
    name = _old_name(age + 60)
    # Until the backend is there, this is an old database nobody is on.
    lock = await _lock_of(name)
    try:
        url = await drill_mod._create_drill_account(name, live_db_url=LIVE_URL)
        await drill_mod._create_scratch_db(name, live_db_url=LIVE_URL, owner=name)
        engine = create_async_engine(drill_mod._scratch_url(url, name), poolclass=NullPool)
        conn = await engine.connect()
    finally:
        await drill_mod._close_maintenance(*lock)
    try:
        await drill_mod.reap_orphaned_scratch_dbs(live_db_url=LIVE_URL)
        await _settled(name)
        assert await _leftovers(name) == ((False, False) if past_the_limit else (True, True))
    finally:
        try:
            await conn.close()
        except Exception:  # noqa: BLE001 - the reaper ended this session
            pass
        await engine.dispose()
        await drill_mod._drop_scratch_db(name, live_db_url=LIVE_URL)
        await drill_mod._drop_drill_account(name, live_db_url=LIVE_URL)


# ── the replay's environment and the real restore ─────────────────────


def test_the_replay_process_gets_nothing_of_the_live_role(monkeypatch) -> None:
    monkeypatch.setenv("SECRET_KEY", "k")
    url = drill_account.account_url(
        "postgresql+asyncpg://live:livepw@db:6432/spatiumddi?ssl=require", "d_1", "drillpw"
    )

    env = drill_account.child_env(url, database="d_1")

    assert (env["PGUSER"], env["PGPASSWORD"], env["PGDATABASE"]) == ("d_1", "drillpw", "d_1")
    assert (env["PGHOST"], env["PGPORT"], env["PGSSLMODE"]) == ("db", "6432", "require")
    assert "livepw" not in str(env) and "SECRET_KEY" not in env
    assert url.endswith("?ssl=require")


async def test_a_restore_refuses_a_backslash_command_and_applies_nothing(
    tmp_path: Path,
) -> None:
    db = f"drill_restore_{uuid.uuid4().hex[:8]}"
    await _sql(f"CREATE DATABASE {db}")
    url = make_url(LIVE_URL).set(database=db).render_as_string(hide_password=False)
    marker = tmp_path / "marker"
    try:
        await _sql("CREATE TABLE kept (v int)", url=url)
        with pytest.raises(
            restore.BackupRestoreError, match="commands a SpatiumDDI backup never has"
        ):
            await restore._run_psql(f"\\! touch {marker}\n".encode(), url)
        assert not marker.exists()
        assert await _sql("SELECT count(*) FROM kept", url=url) == [(0,)]
    finally:
        await _sql(f"DROP DATABASE {db} WITH (FORCE)")


def test_a_dumps_own_frame_is_replaced() -> None:
    dump = (
        b"--\n-- PostgreSQL database dump\n--\n\n\\restrict abc123\n\n-- Dumped\n"
        b"COPY t (v) FROM stdin;\n\\\\restrict abc123\n\\.\n\n\\unrestrict abc123\n\n"
    )

    script = b"".join(restricted_script(dump))

    first, rest = script.split(b"\n", 1)
    key = first.removeprefix(b"\\restrict ")
    assert len(key) == 64
    assert rest.endswith(b"\n\\unrestrict " + key + b"\n")
    assert b"\n\\restrict abc123" not in rest and b"\\unrestrict abc123" not in rest
    # A data line that only looks like it stays.
    assert b"\n\\\\restrict abc123\n" in rest
