"""An "exclude secrets" archive masks a credential kept in clear inside an
address or a config field, keeps the host readable, and what restores from it is
never fetched or posted to as if it were real."""

from __future__ import annotations

import io
import re
import uuid
import zipfile
from types import SimpleNamespace

import asyncpg
import httpx
import pytest
from sqlalchemy import LargeBinary, String, Text, select
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.ext.asyncio import AsyncSession

import app.models  # noqa: F401 — register every model on the metadata
from app.core.crypto import encrypt_str
from app.models.backup import BackupTarget
from app.models.base import Base
from app.models.dns import DNSBlockList
from app.models.event_subscription import EventSubscription
from app.models.settings import PlatformSettings
from app.models.wol_schedule import WolCalendar
from app.services import event_delivery
from app.services.appliance.apt import render_proxy_conf, render_sources_list
from app.services.backup import archive as archive_mod
from app.services.backup import restore
from app.services.backup.migrations import _local_head
from app.services.backup.rewrap import (
    BACKUP_CONFIG_ADDRESS_KEYS,
    ENCRYPTED_COLUMNS,
    HARMLESS_ADDRESS_COLUMNS,
    LEGACY_PLAINTEXT_SECRET_COLUMNS,
    PLAIN_CREDENTIAL_VALUES,
)
from app.services.backup.runner import run_backup_for_target
from app.services.backup.targets import DESTINATIONS
from app.services.backup.targets.base import DestinationConfigError
from app.services.backup.targets.https_put import HttpsPutDestination
from app.services.forward_secrets import MASKED_ADDRESS_MESSAGE, is_masked_address
from tests.test_backup_exclude_secrets_scrub import (  # noqa: F401 — fixture
    _HAVE_PG_TOOLS,
    _PASS,
    _dsn,
    _RequestSession,
    scratch_db,
)

_ADDRESS_NAME = re.compile(r"(url|uri|header|proxy|endpoint|webhook|dsn|feed|link|sources)", re.I)


def test_every_address_or_header_column_is_masked_or_known_harmless() -> None:
    masked = {(p.table, p.column) for p in PLAIN_CREDENTIAL_VALUES}
    covered = masked | set(HARMLESS_ADDRESS_COLUMNS) | set(LEGACY_PLAINTEXT_SECRET_COLUMNS)
    covered |= {(t.strip('"'), c) for t, _pk, c in ENCRYPTED_COLUMNS}

    uncovered = [
        (table.name, column.name)
        for table in Base.metadata.tables.values()
        for column in table.columns
        if isinstance(column.type, (LargeBinary, String, Text, JSONB))
        and _ADDRESS_NAME.search(column.name)
        and (table.name, column.name) not in covered
    ]
    assert not uncovered, (
        "address-like or header-like columns the exclude-secrets scrub has not "
        f"classified — add to PLAIN_CREDENTIAL_VALUES or HARMLESS_ADDRESS_COLUMNS: {uncovered}"
    )
    assert not masked & set(HARMLESS_ADDRESS_COLUMNS)


def test_every_listed_column_exists() -> None:
    for table, column in [(p.table, p.column) for p in PLAIN_CREDENTIAL_VALUES] + list(
        HARMLESS_ADDRESS_COLUMNS
    ):
        assert column in Base.metadata.tables[table].columns, (table, column)


def test_every_address_or_header_field_of_a_backup_driver_is_masked() -> None:
    harmless = {"header_name"}  # the NAME of the header the credential rides in
    for driver in DESTINATIONS.values():
        for spec in driver.config_fields:
            if spec.secret or not _ADDRESS_NAME.search(spec.name):
                continue
            assert spec.name in BACKUP_CONFIG_ADDRESS_KEYS | harmless, (driver.kind, spec.name)


def _rows() -> list[object]:
    return [
        DNSBlockList(
            name="bl",
            source_type="url",
            enabled=False,
            feed_url="https://feeduser:PLANT-feedpw@feeds.example/list?token=PLANT-feedtok",
        ),
        EventSubscription(
            name="wh",
            enabled=False,
            url="https://hooks.example/hook/PLANT-hookpath?token=PLANT-hookq",
        ),
        WolCalendar(
            name="cal",
            kind="ical_url",
            enabled=False,
            url="webcal://cal.example/ical/PLANT-calpath/basic.ics?token=PLANT-calq",
        ),
        BackupTarget(
            name="put",
            kind="https_put",
            enabled=False,
            passphrase_encrypted=b"",
            config={
                "url": "https://store.example/put/PLANT-putpath/{filename}?sig=PLANT-putsig",
                "auth": "none",
                "extra_headers": "X-Api-Key: PLANT-apikey\nX-Trace: PLANT-trace",
            },
        ),
        BackupTarget(
            name="dav",
            kind="webdav",
            enabled=False,
            passphrase_encrypted=b"",
            config={"url": "https://u:PLANT-davpw@dav.example/backups/", "username": "u"},
        ),
        PlatformSettings(
            id=1,
            apt_proxy_http="http://PLANT-proxyuser:PLANT-proxypw@proxy.example:3128/",
            apt_proxy_https="http://PLANT-proxytok@proxys.example:3128",
            apt_sources=[
                {
                    "name": "mirror",
                    "uri": "https://m:PLANT-aptpw@mirror.example/debian",
                    "suites": "trixie",
                    "enabled": True,
                }
            ],
        ),
    ]


async def _archive(db: AsyncSession, monkeypatch: pytest.MonkeyPatch, *, masked: bool) -> bytes:
    head = _local_head()

    async def _head(_db: object) -> str:
        assert head is not None
        return head

    monkeypatch.setattr(archive_mod, "_read_alembic_head", _head)
    data, _name = await archive_mod.build_backup_archive(
        db, passphrase=_PASS, exclude_secrets=masked
    )
    return data


async def _restore(data: bytes, url: str, monkeypatch: pytest.MonkeyPatch) -> None:
    async def _no_safety_dump(_db: object) -> None:
        return None

    monkeypatch.setattr(restore, "_write_pre_restore_safety_dump", _no_safety_dump)
    await restore.apply_backup_restore(
        _RequestSession(),
        archive_bytes=data,
        passphrase=_PASS,
        confirmation_phrase=restore.CONFIRM_PHRASE,
        db_url=url,
    )


@pytest.mark.skipif(not _HAVE_PG_TOOLS, reason="needs the PostgreSQL client tools")
async def test_a_masked_archive_holds_no_planted_value_and_restores(
    db_session: AsyncSession,
    scratch_db: str,  # noqa: F811 — the imported fixture
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db_session.add_all(_rows())
    await db_session.commit()

    data = await _archive(db_session, monkeypatch, masked=True)
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        dump = zf.read("database.sql").decode("utf-8")
    assert re.findall(r"PLANT-\w+", dump) == []
    for host in (
        "feeds.example",
        "hooks.example",
        "cal.example",
        "store.example",
        "dav.example",
        "proxy.example",
        "proxys.example",
        "mirror.example",
    ):
        assert host in dump

    await _restore(data, scratch_db, monkeypatch)
    conn = await asyncpg.connect(_dsn(scratch_db))
    try:
        assert (await conn.fetchval("SELECT feed_url FROM dns_blocklist")).startswith(
            "https://feeduser:***@feeds.example/list?token=***"
        )
        assert await conn.fetchval("SELECT url FROM event_subscription") == (
            "https://hooks.example/…"
        )
        assert await conn.fetchval("SELECT url FROM wol_calendar") == "webcal://cal.example/…"
        config = await conn.fetchval("SELECT config::text FROM backup_target WHERE name='put'")
        assert '"url": "https://store.example/…"' in config or "https://store.example/" in config
        assert "X-Api-Key: ***\\nX-Trace: ***" in config
    finally:
        await conn.close()


@pytest.mark.skipif(not _HAVE_PG_TOOLS, reason="needs the PostgreSQL client tools")
async def test_a_full_archive_restores_every_value(
    db_session: AsyncSession,
    scratch_db: str,  # noqa: F811 — the imported fixture
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db_session.add_all(_rows())
    await db_session.commit()

    await _restore(await _archive(db_session, monkeypatch, masked=False), scratch_db, monkeypatch)
    conn = await asyncpg.connect(_dsn(scratch_db))
    try:
        for query in (
            "SELECT feed_url FROM dns_blocklist",
            "SELECT url FROM event_subscription",
            "SELECT url FROM wol_calendar",
            "SELECT config::text FROM backup_target WHERE name='put'",
            "SELECT apt_proxy_http || apt_sources::text FROM platform_settings",
        ):
            assert "PLANT-" in await conn.fetchval(query), query
    finally:
        await conn.close()


# ── a masked address is never used ────────────────────────────────────


@pytest.mark.parametrize(
    "url",
    [
        "https://hooks.example/…",
        "https://feeduser:***@feeds.example/list",
        "https://feeds.example/list?token=***",
        "http://***@proxy.example:3128/",
        "***",
        "…",
    ],
)
def test_masked_addresses_are_recognised(url: str) -> None:
    assert is_masked_address(url)


@pytest.mark.parametrize(
    "url",
    ["", "https://hooks.example", "https://x.example/list?page=2", "ssh://git@h.example/r"],
)
def test_ordinary_addresses_are_not(url: str) -> None:
    assert not is_masked_address(url)


async def test_a_masked_webhook_is_not_posted_to() -> None:
    def _fail(request: httpx.Request) -> httpx.Response:
        raise AssertionError(f"posted to {request.url}")

    async with httpx.AsyncClient(transport=httpx.MockTransport(_fail)) as client:
        status, error = await event_delivery._deliver_one(  # noqa: SLF001
            client,
            SimpleNamespace(url="https://hooks.example/…", timeout_seconds=5),  # type: ignore[arg-type]
            SimpleNamespace(payload={}, event_type="x", id=uuid.uuid4()),  # type: ignore[arg-type]
            "",
            "1.0.0",
        )
    assert (status, error) == (None, MASKED_ADDRESS_MESSAGE)


@pytest.mark.parametrize(
    "config",
    [
        {"url": "https://store.example/…", "auth": "none"},
        {"url": "https://store.example/r", "auth": "none", "extra_headers": "X-Api-Key: ***"},
    ],
)
def test_a_masked_https_put_target_is_refused(config: dict[str, str]) -> None:
    with pytest.raises(DestinationConfigError, match="masked"):
        HttpsPutDestination().validate_config(config)


@pytest.mark.parametrize(
    ("passphrase", "url", "named", "not_named"),
    [
        (b"", "https://store.example/…", ("fresh passphrase", "'url' or 'extra_headers'"), ()),
        (b"", "https://store.example/up", ("fresh passphrase",), ("extra_headers",)),
        (None, "https://store.example/…", ("'url' or 'extra_headers'",), ("passphrase",)),
    ],
    ids=["both", "passphrase-only", "address-only"],
)
async def test_a_refused_run_names_everything_to_enter_again(
    db_session: AsyncSession,
    passphrase: bytes | None,
    url: str,
    named: tuple[str, ...],
    not_named: tuple[str, ...],
) -> None:
    target = BackupTarget(
        name="put",
        kind="https_put",
        config={"url": url},
        last_run_status="never",
        passphrase_encrypted=encrypt_str("hunter2hunter2") if passphrase is None else passphrase,
    )
    db_session.add(target)
    await db_session.flush()

    result = await run_backup_for_target(db_session, target=target, triggered_by="t")

    assert result["success"] is False
    assert all(words in result["error"] for words in named), result["error"]
    assert not any(words in result["error"] for words in not_named), result["error"]
    assert target.last_run_error == result["error"]


def test_a_masked_apt_proxy_and_source_are_not_rendered() -> None:
    row = PlatformSettings(
        apt_proxy_http="http://***@proxy.example:3128/",
        apt_proxy_https="",
        apt_proxy_no_proxy="",
        apt_sources=[{"uri": "https://***@mirror.example/debian", "suites": "trixie"}],
    )
    assert render_proxy_conf(row) == ""
    assert "mirror.example" not in render_sources_list(row)


async def test_a_masked_feed_and_calendar_are_not_fetched(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.services.wol_scheduler import calendar_sync
    from app.tasks import dns as dns_tasks

    async def _fetched(*_a: object, **_kw: object) -> str:
        raise AssertionError("fetched")

    monkeypatch.setattr(dns_tasks, "safe_get_text", _fetched)
    monkeypatch.setattr(calendar_sync, "fetch_ical_url", _fetched)
    feed = DNSBlockList(
        name="bl", source_type="url", feed_url="https://feeds.example/list?token=***"
    )
    calendar = WolCalendar(name="cal", kind="ical_url", url="https://cal.example/…")
    db_session.add_all([feed, calendar])
    await db_session.commit()

    result = await dns_tasks._refresh_locked(db_session, str(feed.id))  # noqa: SLF001
    assert result["status"] == "error"
    summary = await calendar_sync.sync_calendar(db_session, calendar, force=True)
    assert summary["error"] == MASKED_ADDRESS_MESSAGE
    stored = (await db_session.execute(select(DNSBlockList.last_sync_error))).scalar_one()
    assert MASKED_ADDRESS_MESSAGE in stored
