"""#6583: a restore names every signed zone whose private keys are not in the
archive, whichever engine signs it.

BIND9, PowerDNS and Technitium each make their own DNSSEC keys and keep them on
the DNS server's disk. The warning a restore gives about new DS records asked
for PowerDNS servers only, so an install that signs with BIND9, the default
engine, was told nothing.
"""

from __future__ import annotations

import os
import shutil
import uuid
from datetime import UTC, datetime

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dns import DNSServer, DNSServerGroup, DNSZone
from app.services.backup import restore, sections
from app.services.dns.dnssec_signers import PER_SERVER_SIGNING_DRIVERS
from tests.test_backup_leaves_out_sections_6582 import (  # noqa: F401
    _Install,
    _restore,
    install,
)

_needs_psql = pytest.mark.skipif(shutil.which("psql") is None, reason="needs psql")
_needs_pg_tools = pytest.mark.skipif(
    not all(shutil.which(tool) for tool in ("pg_dump", "pg_restore", "psql")),
    reason="needs the PostgreSQL client tools",
)


async def _zones(db: AsyncSession, driver: str | None, *names: str, **over: object) -> None:
    """Zones in a group of their own, whose one server runs ``driver``."""
    group = DNSServerGroup(name=f"g{uuid.uuid4().hex[:8]}")
    db.add(group)
    await db.flush()
    if driver is not None:
        db.add(
            DNSServer(
                group_id=group.id, name=f"s{uuid.uuid4().hex[:8]}", driver=driver, host="192.0.2.53"
            )
        )
    for name in names:
        db.add(DNSZone(**{"group_id": group.id, "name": name, "dnssec_enabled": True, **over}))
    await db.commit()


async def _warnings() -> list[str]:
    return await restore._collect_post_restore_warnings(os.environ["DATABASE_URL"])


@_needs_psql
@pytest.mark.parametrize("driver", sorted(PER_SERVER_SIGNING_DRIVERS))
async def test_a_signed_zone_is_named_whichever_engine_signs_it(
    db_session: AsyncSession, driver: str
) -> None:
    await _zones(db_session, driver, f"{driver}.example.")

    (said,) = await _warnings()

    assert f"1 signed zone restored: {driver}.example." in said
    assert "not in a backup" in said
    # The same line comes after a restore onto the server that made the keys.
    assert "still has them signs as before" in said


@_needs_psql
async def test_all_engines_share_one_warning_with_the_true_count(db_session: AsyncSession) -> None:
    for n, driver in enumerate(sorted(PER_SERVER_SIGNING_DRIVERS)):
        await _zones(db_session, driver, *(f"z{n}{i}.example." for i in range(5)))

    (said,) = await _warnings()

    assert "15 signed zones restored: z00.example., z01.example." in said
    assert "z14.example. (and 5 more)" in said
    assert "z20.example." not in said


@_needs_psql
async def test_a_zone_whose_keys_are_elsewhere_or_which_is_not_signed_is_not_named(
    db_session: AsyncSession,
) -> None:
    await _zones(db_session, "bind9", "plain.example.", dnssec_enabled=False)
    await _zones(db_session, "bind9", "trashed.example.", deleted_at=datetime.now(UTC))
    # A cloud provider holds the keys of its own zones.
    await _zones(db_session, "route53", "cloud.example.")
    await _zones(db_session, None, "no-server.example.")

    assert await _warnings() == []


@_needs_pg_tools
@pytest.mark.parametrize(("only", "said"), [("dns", True), ("ai", False)])
async def test_a_selective_restore_names_them_only_when_it_restored_zones(
    install: _Install,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
    only: str,
    said: bool,
) -> None:
    await _zones(install.db, "bind9", "signed.example.")
    data = await install.archive()
    assert ("dns_zone" in sections.cascade_closure(sections.tables_for_sections([only]))) is said

    outcome = await _restore(install.url, data, monkeypatch, only)

    assert any("signed.example." in w for w in outcome.warnings) is said


def test_the_dns_sections_text_names_every_engine() -> None:
    """The restore dialog shows it beside the section's box."""
    text = sections.SECTIONS_BY_KEY["dns"].description
    for engine in ("BIND9", "PowerDNS", "Technitium"):
        assert engine in text
    assert "DS records" in text
