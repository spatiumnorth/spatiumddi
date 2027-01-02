"""#7319: a restore sends nothing to a DNS server without an agent, and says so.

There is no agent to write the restored zones, and at a hosted provider a restore must not
delete what nobody asked it to delete there. So the operator is told which servers still
serve the records from before, and nothing brings those back before anyone has looked.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from httpx import AsyncClient
from sqlalchemy import delete, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dns import DNSRecordOp, DNSServer, DNSZone
from app.models.settings import PlatformSettings
from app.tasks.dns_pull import _SINGLETON_ID
from tests._restored_dns import Site, make_site, needs_postgres_tools

pytestmark = needs_postgres_tools

_WWW = {"name": "www", "type": "A", "value": "192.0.2.1"}


@pytest.fixture
def site(
    client: AsyncClient,
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> Site:
    return make_site(client, db_session, monkeypatch, tmp_path)


async def _group(site: Site, *drivers: str) -> uuid.UUID:
    """A group whose servers have a zone. The api would ask the provider for it."""
    group, _agents = await site.group(*drivers)
    site.db.add(DNSZone(group_id=group, name=f"{group.hex}.example.", zone_type="primary"))
    await site.db.commit()
    return group


@pytest.mark.parametrize("known_live", [True, False], ids=["over-the-install", "onto-a-new-one"])
async def test_a_change_that_waited_in_the_archive_is_not_sent_again(
    site: Site, known_live: bool
) -> None:
    """It went out after the backup, as far as anyone can tell, and the zone it deletes may
    have been made again. One that still waits here is still owed."""
    server = await site.server_id(await _group(site, "cloudflare"))
    waited = {
        (op, state): DNSRecordOp(
            server_id=server, zone_name="corp.example.", op=op, record=_WWW, state=state
        )
        for op in ("create", "update", "delete", "zone_delete", "zone_create")
        for state in ("pending", "in_flight")
    }
    still = DNSRecordOp(
        server_id=server, zone_name="corp.example.", op="delete", record=_WWW, state="pending"
    )
    site.db.add_all([*waited.values(), still])
    await site.db.commit()
    marks, owed = {op.id for (kind, _), op in waited.items() if kind == "zone_create"}, still.id
    dump = await site.backup()
    await site.execute(update(DNSRecordOp).where(DNSRecordOp.id != owed).values(state="applied"))
    if not known_live:
        await site.execute(delete(DNSServer))

    await site.restore(dump)

    waiting = select(DNSRecordOp.id).where(DNSRecordOp.state.in_(("pending", "in_flight")))
    left = set(await site.db.scalars(waiting))
    # The mark of a zone that is still to be made says that a zone of its name which is
    # there already is not ours.
    assert left == (marks | {owed} if known_live else marks)


async def test_the_answer_names_the_servers_that_were_sent_nothing(site: Site) -> None:
    named = [await _group(site, driver) for driver in ("cloudflare", "windows_dns")]
    names = [(await site.row(DNSServer, await site.server_id(g))).name for g in named]
    await _group(site, "bind9")
    await site.group("route53")  # it has no zone
    dump = await site.backup()

    (said,) = (await site.restore(dump)).warnings
    assert f"without an agent: {', '.join(sorted(names))}. They go on serving" in said
    assert "scheduled sync" not in said
    # An audit-only restore says nothing about servers. It can still name a table it
    # carried along (report_schedule points at audit_forward_target).
    said_of_audit = (await site.restore(dump, sections=["audit"])).warnings
    assert not any("without an agent" in w for w in said_of_audit)


@pytest.mark.parametrize("on", [True, False], ids=["on", "off"])
async def test_the_scheduled_sync_leaves_time_to_look(site: Site, on: bool) -> None:
    """Its last run in the archive is long past, so it ran in the minute after the restore
    and brought back what was still on the server."""
    await _group(site, "windows_dns")
    settings = await site.db.get(PlatformSettings, _SINGLETON_ID)
    if settings is None:
        settings = PlatformSettings(id=_SINGLETON_ID)
        site.db.add(settings)
    settings.dns_pull_from_server_enabled = on
    settings.dns_pull_from_server_interval_minutes = 45
    settings.dns_pull_from_server_last_run_at = datetime.now(UTC) - timedelta(days=2)
    await site.db.commit()

    (said,) = (await site.restore(await site.backup())).warnings

    in_words = "The scheduled sync is on and does the same by itself, first in 45 minutes."
    assert (in_words in said) is on
    restored = await site.row(PlatformSettings, _SINGLETON_ID)
    since = datetime.now(UTC) - restored.dns_pull_from_server_last_run_at
    assert (since < timedelta(minutes=1)) is on  # what it says about a sync that is off stays
