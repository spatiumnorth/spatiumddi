"""#6582: a backup leaves out the rows of the sections whose text says so.

The restore panel and the guide said that the DNS query log, the DHCP activity
log, the metric samples, the agent ingest receipts and the nmap history are not
in a backup, and ``pg_dump`` ran without a single exclusion, so all of them
were in every archive: the downloads, a destination's runs, and the "Exclude
secrets" archive meant for support.

``ip_address`` holds a foreign key into ``nmap_scan`` (the last profile scan),
so an archive without the scans has to come back with that column emptied, on
every way a dump is replayed: the full restore of either format, the selective
one and the restore drill.

These run the real ``pg_dump``, ``pg_restore`` and ``psql`` against a scratch
database built from the models and owned by a role that is not a superuser, the
shape an appliance has.
"""

from __future__ import annotations

import asyncio
import importlib
import io
import json
import os
import re
import shutil
import uuid
import zipfile
from collections.abc import AsyncIterator
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import asyncpg
import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from app.api.v1.backup.router import _restore_note
from app.config import settings
from app.core.crypto import encrypt_str
from app.core.security import create_access_token, hash_password
from app.models.agent_ingest import AgentIngestReceipt
from app.models.audit import AuditLog
from app.models.auth import User
from app.models.backup import BackupTarget
from app.models.base import Base
from app.models.dhcp import DHCPDiscoverRate, DHCPLease, DHCPServer, DHCPServerGroup
from app.models.dns import DNSServer, DNSServerGroup
from app.models.ipam import IPAddress, IPBlock, IPSpace, Subnet
from app.models.logs import DHCPLogEntry, DNSQueryLogEntry
from app.models.metrics import DHCPMetricSample, DNSMetricSample
from app.models.nmap import NmapScan
from app.services.backup import archive as archive_mod
from app.services.backup import drill, pre_upgrade, restore, runner, sections
from app.services.backup.migrations import _local_head

_HAVE_PG_TOOLS = all(shutil.which(tool) for tool in ("pg_dump", "pg_restore", "psql"))
_needs_pg_tools = pytest.mark.skipif(not _HAVE_PG_TOOLS, reason="needs the PostgreSQL client tools")

_URL = os.environ["DATABASE_URL"]
_PASS = "restore-6582-passphrase"

# What the page and the guide say a backup does not hold.
_LEFT_OUT = {
    "logs": ("dns_query_log_entry", "dhcp_log_entry"),
    "metrics": ("dns_metric_sample", "dhcp_metric_sample", "dhcp_discover_rate"),
    "agent_ingest_receipts": ("agent_ingest_receipt",),
    "nmap_history": ("nmap_scan",),
}
_LEFT_OUT_TABLES = sorted(t for tables in _LEFT_OUT.values() for t in tables)
# And what they say that every backup still shows about clients: which device
# had which address and when, and the names that DNS threat analytics kept.
_STILL_SHOWS = {
    "dhcp_lease",
    "dhcp_lease_history",
    "ip_mac_history",
    "network_arp_entry",
    "network_fdb_entry",
    "dns_rpz_hit",
    "dns_client_window",
    "alert_event",
}
_FULL = {t: 1 for t in _LEFT_OUT_TABLES}
_EMPTY = {t: 0 for t in _LEFT_OUT_TABLES}


# ── the catalogue ─────────────────────────────────────────────────────


def test_the_catalogue_leaves_out_exactly_what_its_text_says() -> None:
    """A section says that a backup leaves it out exactly when it does, so the
    text and the dump cannot part again."""
    says = {s.key for s in sections.SECTIONS if re.search(r"\bExcluded\b", s.description)}
    assert says == set(_LEFT_OUT)
    assert set(sections.left_out_section_keys()) == set(_LEFT_OUT)
    assert sorted(sections.left_out_tables()) == _LEFT_OUT_TABLES


def test_a_key_into_a_left_out_table_can_be_emptied() -> None:
    """The replay empties what pointed at a row the archive left out. A column
    that may not be NULL could not be, and every restore would fail on it."""
    pointers = sections.pointers_into_left_out()
    assert ("ip_address", "last_profile_scan_id", "nmap_scan", "id") in pointers
    gone = set(sections.left_out_tables())
    for table in Base.metadata.tables.values():
        if table.name in gone:
            continue
        for key in table.foreign_key_constraints:
            if key.referred_table.name not in gone:
                continue
            assert len(key.elements) == 1, f"{table.name}: a key of several columns"
            column = key.elements[0].parent
            assert column.nullable, f"{table.name}.{column.name} may not be NULL"
            assert (
                table.name,
                column.name,
                key.referred_table.name,
                key.elements[0].column.name,
            ) in pointers


# ── an install, and its archives ──────────────────────────────────────


def _url_for(dbname: str, user: str | None = None, password: str | None = None) -> str:
    parts = urlsplit(_URL)
    netloc = parts.netloc
    if user is not None:
        netloc = f"{user}:{password}@{netloc.rsplit('@', 1)[-1]}"
    return urlunsplit(parts._replace(netloc=netloc, path=f"/{dbname}"))


def _dsn(url: str) -> str:
    return url.replace("+asyncpg", "")


async def _admin(*statements: str) -> None:
    conn = await asyncpg.connect(_dsn(_url_for("postgres")))
    try:
        for statement in statements:
            await conn.execute(statement)
    finally:
        await conn.close()


async def _rows(url: str, sql: str) -> list[tuple[Any, ...]]:
    conn = await asyncpg.connect(_dsn(url))
    try:
        return [tuple(r) for r in await conn.fetch(sql)]
    finally:
        await conn.close()


async def _counts(url: str) -> dict[str, int]:
    return {
        t: (await _rows(url, f"SELECT count(*) FROM {t}"))[0][0]  # noqa: S608 (fixed names)
        for t in _LEFT_OUT_TABLES
    }


async def _address(url: str) -> dict[str, Any]:
    """The one address: its name, whether it still says when it was profiled,
    and the scan it points at."""
    rows = await _rows(
        url,
        "SELECT a.hostname, a.last_profiled_at IS NOT NULL, a.last_profile_scan_id, s.target_ip "
        "FROM ip_address a LEFT JOIN nmap_scan s ON s.id = a.last_profile_scan_id",
    )
    assert len(rows) == 1, rows
    return dict(zip(("hostname", "profiled", "scan_id", "scanned"), rows[0], strict=True))


async def _foreign_keys(url: str) -> list[tuple[Any, ...]]:
    return await _rows(
        url,
        "SELECT c.conrelid::regclass::text, c.conname, pg_get_constraintdef(c.oid), "
        "c.convalidated FROM pg_constraint c JOIN pg_namespace n ON n.oid = c.connamespace "
        "WHERE c.contype = 'f' AND n.nspname = 'public' ORDER BY 1, 2",
    )


async def _seed(db: AsyncSession) -> None:
    now = datetime.now(UTC)
    dns_group, dhcp_group = DNSServerGroup(name="g6582"), DHCPServerGroup(name="h6582")
    space = IPSpace(name="sp6582", description="")
    db.add_all([dns_group, dhcp_group, space])
    await db.flush()
    dns = DNSServer(group_id=dns_group.id, name="ns1", driver="bind9", host="192.0.2.53")
    dhcp = DHCPServer(server_group_id=dhcp_group.id, name="kea1", driver="kea", host="192.0.2.67")
    block = IPBlock(space_id=space.id, network="10.65.0.0/16", name="b")
    db.add_all([dns, dhcp, block])
    await db.flush()
    subnet = Subnet(space_id=space.id, block_id=block.id, network="10.65.82.0/24", name="s")
    db.add(subnet)
    await db.flush()
    address = IPAddress(
        subnet_id=subnet.id, address="10.65.82.10", status="allocated", hostname="printer"
    )
    db.add(address)
    await db.flush()
    scan = NmapScan(
        target_ip="10.65.82.10", ip_address_id=address.id, preset="quick", status="completed"
    )
    db.add(scan)
    await db.flush()
    address.last_profiled_at, address.last_profile_scan_id = now, scan.id
    db.add_all(
        [
            DNSQueryLogEntry(
                server_id=dns.id, ts=now, client_ip="10.65.82.10", qname="asked.example", raw="q"
            ),
            DHCPLogEntry(server_id=dhcp.id, ts=now, raw="a"),
            DNSMetricSample(server_id=dns.id, bucket_at=now, queries_total=1),
            DHCPMetricSample(server_id=dhcp.id, bucket_at=now, discover=1),
            DHCPDiscoverRate(
                server_id=dhcp.id,
                kind="mac",
                subject="02:00:00:00:65:82",
                discovers=9,
                window_seconds=60,
                window_end=now,
            ),
            AgentIngestReceipt(
                server_id=dns.id, batch_id=uuid.uuid4().hex, stream="dns.metrics", received_at=now
            ),
            DHCPLease(
                server_id=dhcp.id,
                ip_address="10.65.82.77",
                mac_address="02:00:00:00:65:77",
                state="active",
            ),
        ]
    )
    await db.commit()


@dataclass
class _Install:
    url: str
    db: AsyncSession

    async def archive(self, **kw: Any) -> bytes:
        data, _name = await archive_mod.build_backup_archive(self.db, passphrase=_PASS, **kw)
        await self.db.rollback()
        return data


@pytest.fixture
async def install(monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[_Install]:
    """An install with one row in every table a backup leaves out, whose
    database the archive builder reads."""
    suffix = uuid.uuid4().hex[:10]
    role, password, dbname = f"r6582_{suffix}", f"pw-{suffix}", f"spatiumddi_test_6582_{suffix}"
    await _admin(
        f"CREATE ROLE \"{role}\" LOGIN PASSWORD '{password}' "
        "NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS",
        f'CREATE DATABASE "{dbname}" OWNER "{role}"',
    )
    url = _url_for(dbname, role, password)
    engine = create_async_engine(url, poolclass=NullPool)
    try:
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
            await conn.exec_driver_sql(
                "CREATE TABLE alembic_version (version_num varchar(32) PRIMARY KEY)"
            )
            await conn.exec_driver_sql(f"INSERT INTO alembic_version VALUES ('{_local_head()}')")
        async with AsyncSession(engine, expire_on_commit=False) as db:
            await _seed(db)
        assert await _counts(url) == _FULL
        assert (await _address(url))["scanned"] == "10.65.82.10"
        monkeypatch.setattr(settings, "database_url", url)
        async with AsyncSession(engine, expire_on_commit=False) as db:
            yield _Install(url, db)
    finally:
        await engine.dispose()
        await _admin(
            f'DROP DATABASE IF EXISTS "{dbname}" WITH (FORCE)', f'DROP ROLE IF EXISTS "{role}"'
        )


def _member(data: bytes, name: str) -> bytes:
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        return zf.read(name)


def _manifest(data: bytes) -> dict[str, Any]:
    return json.loads(_member(data, "manifest.json"))


async def _tables_with_rows(data: bytes, tmp_path: Path) -> set[str]:
    """The tables whose rows the archive's dump holds, whatever its format."""
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        if "database.sql" in zf.namelist():
            return set(
                re.findall(r'^COPY "public"\."(\w+)"', zf.read("database.sql").decode(), re.M)
            )
    dump = tmp_path / f"{uuid.uuid4().hex}.dump"
    dump.write_bytes(_member(data, "database.dump"))
    proc = await asyncio.create_subprocess_exec(
        "pg_restore", "--list", str(dump), stdout=asyncio.subprocess.PIPE
    )
    out, _ = await proc.communicate()
    assert proc.returncode == 0
    return set(re.findall(r" TABLE DATA public (\w+) ", out.decode()))


# ── what is in an archive ─────────────────────────────────────────────


@_needs_pg_tools
@pytest.mark.parametrize("exclude_secrets", [False, True], ids=["ordinary", "exclude-secrets"])
async def test_a_backup_holds_no_row_it_says_it_leaves_out(
    install: _Install, tmp_path: Path, exclude_secrets: bool
) -> None:
    data = await install.archive(exclude_secrets=exclude_secrets)

    held = await _tables_with_rows(data, tmp_path)
    assert held.isdisjoint(_LEFT_OUT_TABLES), sorted(held & set(_LEFT_OUT_TABLES))
    # The rest is all there: leases are volatile too and stay in.
    assert {"subnet", "ip_address", "alembic_version"} <= held
    assert _STILL_SHOWS <= held, "the page and the guide say that these are in"
    manifest = _manifest(data)
    assert manifest["excluded_sections"] == list(_LEFT_OUT)
    assert set(manifest["included_sections"]) == {
        s.key for s in sections.SECTIONS if s.key not in _LEFT_OUT
    }
    readme = _member(data, "README.txt").decode()
    for key in _LEFT_OUT:
        assert sections.SECTIONS_BY_KEY[key].label in readme


@_needs_pg_tools
@pytest.mark.parametrize("exclude_secrets", [False, True], ids=["ordinary", "exclude-secrets"])
async def test_a_whole_backup_holds_them_all(
    install: _Install, tmp_path: Path, exclude_secrets: bool
) -> None:
    data = await install.archive(whole=True, exclude_secrets=exclude_secrets)

    assert set(_LEFT_OUT_TABLES) <= await _tables_with_rows(data, tmp_path)
    manifest = _manifest(data)
    assert manifest["excluded_sections"] == []
    assert set(manifest["included_sections"]) == {s.key for s in sections.SECTIONS}
    assert "Left out" not in _member(data, "README.txt").decode()


@_needs_pg_tools
async def test_the_copies_the_product_makes_for_itself_stay_whole(
    install: _Install, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The safety dump of a restore and the snapshot of an upgrade put the
    install back as it was, its logs of an hour ago included."""
    monkeypatch.setattr(restore, "PRE_RESTORE_DIR", tmp_path / "safety")
    path = await restore._write_pre_restore_safety_dump(install.db)
    assert path is not None
    assert set(_LEFT_OUT_TABLES) <= await _tables_with_rows(Path(path).read_bytes(), tmp_path)

    monkeypatch.setattr(pre_upgrade, "_verify", lambda _path: {"pre_upgrade": {}})
    taken = await pre_upgrade._take(tmp_path / "snapshot", {"from_head": "aaa", "to_head": "bbb"})
    snapshot = (tmp_path / "snapshot" / taken["filename"]).read_bytes()
    assert set(_LEFT_OUT_TABLES) <= await _tables_with_rows(snapshot, tmp_path)


async def test_a_destinations_run_asks_for_no_whole_archive(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A run of a destination leaves the same sections out as a download."""
    asked: list[set[str]] = []

    async def _dump(path: Path, *, leave_out: Any = (), **_kw: Any) -> None:
        asked.append(set(leave_out))
        path.write_bytes(b"dump")

    monkeypatch.setattr(archive_mod, "_run_pg_dump", _dump)

    target = BackupTarget(
        name="t6582",
        kind="local_volume",
        config={"path": str(tmp_path)},
        passphrase_encrypted=encrypt_str(_PASS),
        retention_keep_last_n=3,
    )
    db_session.add(target)
    await db_session.commit()

    result = await runner.run_backup_for_target(db_session, target=target, triggered_by="schedule")

    assert result["success"], result
    assert asked == [set(_LEFT_OUT_TABLES)]


# ── putting one back ──────────────────────────────────────────────────


class _RequestSession:
    async def close(self) -> None:
        return None


async def _restore(
    url: str, data: bytes, monkeypatch: pytest.MonkeyPatch, *only: str
) -> restore.RestoreOutcome:
    async def _no_safety_dump(_db: object) -> None:
        return None

    monkeypatch.setattr(restore, "_write_pre_restore_safety_dump", _no_safety_dump)
    return await restore.apply_backup_restore(
        _RequestSession(),
        archive_bytes=data,
        passphrase=_PASS,
        confirmation_phrase=restore.CONFIRM_PHRASE,
        db_url=url,
        sections=list(only) or None,
    )


@_needs_pg_tools
@pytest.mark.parametrize("exclude_secrets", [False, True], ids=["custom", "plain"])
async def test_a_full_restore_brings_the_addresses_back_without_their_scans(
    install: _Install, monkeypatch: pytest.MonkeyPatch, exclude_secrets: bool
) -> None:
    keys = await _foreign_keys(install.url)
    data = await install.archive(exclude_secrets=exclude_secrets)

    await _restore(install.url, data, monkeypatch)

    assert await _counts(install.url) == _EMPTY
    assert await _address(install.url) == {
        "hostname": "printer",
        "profiled": True,
        "scan_id": None,
        "scanned": None,
    }
    assert await _foreign_keys(install.url) == keys
    assert await _rows(install.url, "SELECT count(*) FROM dhcp_lease") == [(1,)]


@_needs_pg_tools
async def test_a_selective_restore_does_too_and_says_what_is_empty_now(
    install: _Install, monkeypatch: pytest.MonkeyPatch
) -> None:
    keys = await _foreign_keys(install.url)
    data = await install.archive()
    await _rows(install.url, "UPDATE ip_address SET hostname = 'renamed' RETURNING 1")

    outcome = await _restore(install.url, data, monkeypatch, "ipam")

    assert (await _address(install.url))["hostname"] == "printer"
    assert (await _address(install.url))["scan_id"] is None
    assert await _foreign_keys(install.url) == keys
    # ``nmap_scan`` holds a key into the addresses, so the emptying reached it.
    assert (await _counts(install.url))["nmap_scan"] == 0
    reached = [w for w in outcome.warnings if "outside the sections you selected" in w]
    assert len(reached) == 1, outcome.warnings
    assert "nmap_scan" not in reached[0]
    assert "ip_address" not in outcome.cascade_widened_tables
    assert "nmap_scan" not in outcome.cascade_widened_tables, "emptied, not restored"
    emptied = [w for w in outcome.warnings if "nmap_scan" in w]
    assert len(emptied) == 1, outcome.warnings
    assert "empty now" in emptied[0]


@_needs_pg_tools
@pytest.mark.parametrize("only", [(), ("ipam",)], ids=["full", "selective"])
async def test_an_archive_that_holds_them_still_brings_them_back(
    install: _Install, monkeypatch: pytest.MonkeyPatch, only: tuple[str, ...]
) -> None:
    """The archives of every release before this one, and a whole one."""
    data = await install.archive(whole=True)
    await _rows(install.url, "UPDATE ip_address SET last_profile_scan_id = NULL RETURNING 1")

    outcome = await _restore(install.url, data, monkeypatch, *only)

    assert await _counts(install.url) == _FULL
    assert (await _address(install.url))["scanned"] == "10.65.82.10"
    assert not any("empty now" in w for w in outcome.warnings)


@_needs_pg_tools
async def test_a_section_the_archive_leaves_out_is_refused_and_nothing_changes(
    install: _Install, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Restored on its own it would empty this install's rows and load none."""
    data = await install.archive()

    with pytest.raises(restore.BackupRestoreError, match="does not hold") as refused:
        await _restore(install.url, data, monkeypatch, "logs", "auth")

    assert sections.SECTIONS_BY_KEY["logs"].label in str(refused.value)
    assert sections.SECTIONS_BY_KEY["auth"].label not in str(refused.value)
    assert await _counts(install.url) == _FULL
    # The one it does hold can be restored, and an older archive refuses none.
    assert archive_mod.left_out_sections({}) == []
    assert archive_mod.left_out_sections({"excluded_sections": "logs"}) == []
    assert archive_mod.left_out_sections({"excluded_sections": ["logs", "later", 3]}) == ["logs"]


@_needs_pg_tools
async def test_a_dump_cut_short_is_not_half_restored(
    install: _Install, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The replay reads the archive in two parts now: neither may be committed
    without the other."""
    data = await install.archive()
    dump = _member(data, "database.dump")
    buf = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(data)) as src, zipfile.ZipFile(buf, "w") as out:
        for name in src.namelist():
            body = dump[: len(dump) * 2 // 3] if name == "database.dump" else src.read(name)
            out.writestr(name, body)

    with pytest.raises(restore.BackupRestoreError, match="nothing was applied"):
        await _restore(install.url, buf.getvalue(), monkeypatch)

    assert await _counts(install.url) == _FULL
    assert (await _address(install.url))["scanned"] == "10.65.82.10"


def _second_pg_restore(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *, writes: str = "", then: str
) -> None:
    """A ``pg_restore`` in front of the real one: its first part of the script ends with
    ``writes``, and for the second it does ``then``."""
    real = shutil.which("pg_restore")
    (tmp_path / "pg_restore").write_text(f"""#!/bin/sh
case "$*" in
*--section=post-data*) {then} ;;
*) {real} "$@" && printf '%s\\n' '{writes}' ;;
esac
""")
    (tmp_path / "pg_restore").chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}:{os.environ['PATH']}")


_FAILS = "echo 'pg_restore: error: out of memory' >&2; exit 1"


@_needs_pg_tools
@pytest.mark.parametrize(
    ("first_part_ends_with", "outcome"),
    [
        ("", "nothing was applied"),
        ("COMMIT;", "part of the archive may have been applied"),
        ("SELECT pg_terminate_backend(pg_backend_pid());", "is not known"),
    ],
    ids=["transaction-open", "archive-ended-it", "connection-lost"],
)
async def test_a_second_part_that_fails_says_what_is_known(
    install: _Install,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    first_part_ends_with: str,
    outcome: str,
) -> None:
    """The rows are in by then and the constraints are not. "Nothing was applied" is said
    after ``psql`` was heard to the end, not because ``pg_restore`` failed."""
    data = await install.archive()
    _second_pg_restore(tmp_path, monkeypatch, writes=first_part_ends_with, then=_FAILS)

    with pytest.raises(restore.BackupRestoreError) as exc:
        await _restore(install.url, data, monkeypatch)

    said, kept = str(exc.value), await _counts(install.url) == _FULL
    assert outcome in said
    assert ("nothing was applied" in said) == (outcome == "nothing was applied")
    assert kept == (first_part_ends_with != "COMMIT;")
    if outcome == "nothing was applied":
        assert said.startswith("pg_restore failed (exit 1): pg_restore: error: out of memory;")
        assert exc.value.audit_reason == "pg_restore failed (exit 1)"


@_needs_pg_tools
@pytest.mark.parametrize("exclude_secrets", [False, True], ids=["custom", "plain"])
async def test_a_restore_drill_passes_on_an_archive_without_the_scans(
    install: _Install, monkeypatch: pytest.MonkeyPatch, exclude_secrets: bool
) -> None:
    data = await install.archive(exclude_secrets=exclude_secrets)

    class _Driver:
        async def list_archives(self, *, config: dict[str, Any]) -> list[Any]:
            from app.services.backup.targets.base import ArchiveListing

            return [
                ArchiveListing(
                    filename="spatiumddi-backup-x.zip", size_bytes=10, created_at=datetime.now(UTC)
                )
            ]

        async def download(self, **_kw: Any) -> bytes:
            return data

    monkeypatch.setattr(drill, "get_destination", lambda _kind: _Driver())
    monkeypatch.setattr(drill, "decrypt_config_secrets", lambda _d, c: c)
    monkeypatch.setattr(drill, "decrypt_str", lambda _b: _PASS)
    target = BackupTarget(name="t", kind="local_volume", config={}, passphrase_encrypted=b"x")

    outcome = await drill._execute(target, live_db_url=_URL)

    replayed = next(a for a in outcome.assertions if a.name == "dump_replays_cleanly")
    assert replayed.status == drill.PASS, replayed


# ── the route and the preview ─────────────────────────────────────────


async def _superadmin(db: AsyncSession) -> dict[str, str]:
    user = User(
        username=f"b{uuid.uuid4().hex[:6]}",
        email=f"{uuid.uuid4().hex[:6]}@example.test",
        display_name="b",
        hashed_password=hash_password("x" * 12),
        is_superadmin=True,
    )
    db.add(user)
    await db.commit()
    return {"Authorization": f"Bearer {create_access_token(str(user.id))}"}


@pytest.mark.usefixtures("backup_confirmed")
@pytest.mark.parametrize(("form", "whole"), [({}, False), ({"whole": "true"}, True)])
async def test_the_download_leaves_them_out_unless_it_is_asked_for_a_whole_one(
    client: AsyncClient,
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    form: dict[str, str],
    whole: bool,
) -> None:
    backup_router = importlib.import_module("app.api.v1.backup.router")
    asked: dict[str, Any] = {}

    async def _build(_db: object, **kw: Any) -> tuple[bytes, str]:
        asked.update(kw)
        return b"zip", f"spatiumddi-backup-6582-{whole}.zip"

    monkeypatch.setattr(backup_router, "build_backup_archive", _build)
    resp = await client.post(
        "/api/v1/backup/create-and-download",
        headers=await _superadmin(db_session),
        data={"passphrase": _PASS, **form},
    )

    assert resp.status_code == 200, resp.text
    assert asked["whole"] is whole
    entry = (
        await db_session.execute(
            select(AuditLog).where(
                AuditLog.resource_display == f"spatiumddi-backup-6582-{whole}.zip"
            )
        )
    ).scalar_one()
    assert entry.new_value["whole"] is whole


async def test_the_section_list_says_which_a_backup_leaves_out(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    resp = await client.get("/api/v1/backup/sections", headers=await _superadmin(db_session))
    assert resp.status_code == 200, resp.text
    listed = {s["key"]: s["left_out"] for s in resp.json()["sections"]}
    assert {k for k, left_out in listed.items() if left_out} == set(_LEFT_OUT)


def test_the_preview_says_what_the_archive_leaves_out() -> None:
    def _zip(**manifest: Any) -> bytes:
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr(
                "manifest.json",
                json.dumps(
                    {
                        "format": "spatiumddi-backup",
                        "format_version": 2,
                        "dump_format": "custom",
                        **manifest,
                    }
                ),
            )
            zf.writestr("database.dump", b"x")
            zf.writestr("secrets.enc", b"x")
        return buf.getvalue()

    new = archive_mod.manifest_preview_payload(_zip(excluded_sections=["logs", "nmap_history"]))
    assert new["left_out_sections"] == ["logs", "nmap_history"]
    old = archive_mod.manifest_preview_payload(_zip(included_sections=["all_persistent"]))
    assert old["left_out_sections"] == []
    # The preview of an archive at a destination has a schema of its own, which
    # drops what it does not name. It may name more: a route can add to this.
    from app.api.v1.backup.targets import ArchiveManifestPreviewResponse

    assert set(new) <= set(ArchiveManifestPreviewResponse.model_fields)


@pytest.mark.parametrize(
    ("selective", "manifest", "said"),
    [
        (False, {"excluded_sections": ["logs", "nmap_history"]}, True),
        (True, {"excluded_sections": ["logs", "nmap_history"]}, False),
        (False, {"included_sections": ["all_persistent"]}, False),
    ],
    ids=["full", "selective", "of-an-earlier-release"],
)
def test_the_result_of_a_full_restore_says_what_starts_empty(
    selective: bool, manifest: dict[str, Any], said: bool
) -> None:
    note = _restore_note(
        restore.RestoreOutcome(
            manifest=manifest,
            pre_restore_path="/var/lib/spatiumddi/backups/x.zip",
            secrets_payload_keys=[],
            duration_ms=1,
            selective=selective,
        )
    )
    labels = [sections.SECTIONS_BY_KEY[key].label for key in ("logs", "nmap_history")]
    assert (f"start empty: {', '.join(labels)}." in note) is said
