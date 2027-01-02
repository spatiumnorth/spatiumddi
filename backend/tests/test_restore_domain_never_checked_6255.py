"""A restore does not bring "unsigned" back for never-answered domains (#6255).

An archive from an earlier release stores ``dnssec_signed = false`` for them,
and a selective restore loads that into the current schema, where no migration
runs over it. These run the real restore against a scratch database.
"""

from __future__ import annotations

import uuid

import asyncpg
import pytest
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from app.models.base import Base
from app.models.domain import Domain
from tests.test_selective_restore_app_role_1693 import (
    _HEAD,
    _admin,
    _archive,
    _dsn,
    _pg_dump,
    _restore,
    _url_for,
    pytestmark,  # noqa: F401 — needs the PostgreSQL client tools
)


@pytest.mark.asyncio
@pytest.mark.parametrize("sections", [(), ("network_modeling",)], ids=["full", "selective"])
async def test_restored_unanswered_domains_read_unknown(
    sections: tuple[str, ...], monkeypatch: pytest.MonkeyPatch
) -> None:
    dbname = f"spatiumddi_test_dn_{uuid.uuid4().hex[:10]}"
    admin = await _admin()
    try:
        await admin.execute(f'CREATE DATABASE "{dbname}"')
    finally:
        await admin.close()
    url = _url_for(dbname)
    engine = create_async_engine(url, poolclass=NullPool)
    try:
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        c = await asyncpg.connect(_dsn(url))
        try:
            await c.execute(
                "CREATE TABLE alembic_version (version_num varchar(32) NOT NULL, "
                "CONSTRAINT alembic_version_pkc PRIMARY KEY (version_num))"
            )
            await c.execute("INSERT INTO alembic_version VALUES ($1)", _HEAD)
        finally:
            await c.close()
        async with AsyncSession(engine) as db:
            db.add_all(
                [
                    Domain(name="never-6255.com", dnssec_signed=False),
                    Domain(name="unsigned-6255.com", dnssec_signed=False, whois_data={"a": 1}),
                ]
            )
            await db.commit()
        archive = _archive(await _pg_dump(url))

        await _restore(url, archive, monkeypatch, sections=sections)

        c = await asyncpg.connect(_dsn(url))
        try:
            rows = await c.fetch("SELECT name, dnssec_signed FROM domain ORDER BY name")
        finally:
            await c.close()
        assert [tuple(r) for r in rows] == [
            ("never-6255.com", None),
            ("unsigned-6255.com", False),
        ]
    finally:
        await engine.dispose()
        admin = await _admin()
        try:
            await admin.execute(f'DROP DATABASE IF EXISTS "{dbname}" WITH (FORCE)')
        finally:
            await admin.close()
