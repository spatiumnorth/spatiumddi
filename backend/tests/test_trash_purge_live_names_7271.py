"""The Trash purge and names that are live again (#7271, #7274).

#7271: the nightly purge tells an agentless provider once more that a record
it takes out of the Trash is deleted. The same record may be live again by
then, in its zone or in a zone made again under a new row.

#7274: purging a trashed zone dropped the changes waiting for the live zone of
the same name.

The providers here are dictionaries in memory. ``_Provider`` deletes the way
the drivers do: Route 53 and most others take the op's value away, Windows DNS
and Hetzner write the set the op carries, and Azure DNS deletes a CNAME
whatever it points at.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.crypto import encrypt_dict
from app.core.security import create_access_token, hash_password
from app.drivers.dns.base import RecordChangeResult
from app.models.auth import User
from app.models.dns import DNSRecord, DNSRecordOp, DNSServer, DNSServerGroup, DNSView, DNSZone
from app.tasks.trash_purge import _purge_dns_zones, _retract_records_from_providers

_SET_WRITERS = ("windows_dns", "hetzner")


class _Provider:
    """One account: ``{(name, type): {values}}``."""

    def __init__(self, driver: str, held: dict[tuple[str, str], set[str]]) -> None:
        self.driver = driver
        self.held = {k: set(v) for k, v in held.items()}

    async def apply_record_change(self, _server: Any, change: Any) -> None:
        key = (change.record.name, change.record.record_type)
        values = self.held.setdefault(key, set())
        if self.driver in _SET_WRITERS and change.rrset is not None:
            values.clear()
            values.update(m.value for m in change.rrset.members)
        elif change.op != "delete":
            values.add(change.record.value)
        elif self.driver == "azure_dns" and key[1] == "CNAME":
            values.clear()
        else:
            values.discard(change.record.value)
        if not values:
            del self.held[key]

    async def apply_record_changes(self, server: Any, changes: list[Any]) -> list[Any]:
        for change in changes:
            await self.apply_record_change(server, change)
        return [RecordChangeResult(ok=True) for _ in changes]


def _provider(
    monkeypatch: pytest.MonkeyPatch, driver: str, held: dict[tuple[str, str], set[str]]
) -> _Provider:
    provider = _Provider(driver, held)
    monkeypatch.setattr("app.services.dns.record_ops.get_driver", lambda _name: provider)
    return provider


async def _group(
    db: AsyncSession, driver: str, host: str = "dc1.corp.test"
) -> tuple[DNSServerGroup, DNSServer]:
    grp = DNSServerGroup(name=f"g7271-{uuid.uuid4().hex[:6]}")
    db.add(grp)
    await db.flush()
    server = DNSServer(
        group_id=grp.id,
        driver=driver,
        host=host,
        name=f"srv-{uuid.uuid4().hex[:6]}",
        is_primary=True,
        is_enabled=True,
        credentials_encrypted=encrypt_dict({"username": "u", "password": "p"}),
    )
    db.add(server)
    await db.flush()
    return grp, server


async def _zone(
    db: AsyncSession,
    grp: DNSServerGroup,
    name: str,
    *,
    view: DNSView | None = None,
    trashed_days: int | None = None,
) -> DNSZone:
    zone = DNSZone(
        group_id=grp.id,
        view_id=view.id if view else None,
        name=name,
        zone_type="primary",
        kind="forward",
        primary_ns="ns1.example.",
        admin_email="admin.example.",
    )
    if trashed_days is not None:
        zone.deleted_at = datetime.now(UTC) - timedelta(days=trashed_days)
        zone.deletion_batch_id = uuid.uuid4()
    db.add(zone)
    await db.flush()
    return zone


async def _record(
    db: AsyncSession,
    zone: DNSZone,
    value: str,
    *,
    name: str = "www",
    rtype: str = "A",
    trashed_days: int | None = None,
    batch: uuid.UUID | None = None,
) -> DNSRecord:
    rec = DNSRecord(
        zone_id=zone.id,
        name=name,
        fqdn=f"{name}.{zone.name}",
        record_type=rtype,
        value=value,
    )
    if trashed_days is not None:
        rec.deleted_at = datetime.now(UTC) - timedelta(days=trashed_days)
        rec.deletion_batch_id = batch or uuid.uuid4()
    db.add(rec)
    await db.flush()
    return rec


async def _purge(db: AsyncSession) -> int:
    retracted = await _retract_records_from_providers(
        db, datetime.now(UTC) - timedelta(days=30), set()
    )
    await db.commit()  # the provider is written by the commit
    return retracted


def _name() -> str:
    return f"z{uuid.uuid4().hex[:8]}.example."


_WWW = ("www", "A")


@pytest.mark.parametrize("driver", ["route53", "windows_dns"])
@pytest.mark.asyncio
async def test_a_record_that_was_made_again_stays(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, driver: str
) -> None:
    grp, _ = await _group(db_session, driver)
    zone = await _zone(db_session, grp, _name())
    await _record(db_session, zone, "192.0.2.10", trashed_days=40)
    await _record(db_session, zone, "192.0.2.10")
    provider = _provider(monkeypatch, driver, {_WWW: {"192.0.2.10"}})

    assert await _purge(db_session) == 0
    assert provider.held == {_WWW: {"192.0.2.10"}}


@pytest.mark.parametrize("driver", ["route53", "windows_dns"])
@pytest.mark.parametrize("now", ["192.0.2.10", "192.0.2.20"])
@pytest.mark.asyncio
async def test_a_zone_that_was_made_again_keeps_its_records(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, driver: str, now: str
) -> None:
    """The old record's zone row is in the Trash; the name is live in a new one."""
    grp, _ = await _group(db_session, driver)
    name = _name()
    old = await _zone(db_session, grp, name, trashed_days=10)
    await _record(db_session, old, "192.0.2.10", trashed_days=40)
    new = await _zone(db_session, grp, name)
    await _record(db_session, new, now)
    provider = _provider(monkeypatch, driver, {_WWW: {now}})

    await _purge(db_session)
    assert provider.held == {_WWW: {now}}


@pytest.mark.parametrize("driver", ["route53", "windows_dns"])
@pytest.mark.asyncio
async def test_what_is_really_gone_is_still_deleted(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, driver: str
) -> None:
    """The backstop of #632: the provider never heard of the first delete. Of
    two addresses, only the one that was made again stays."""
    grp, _ = await _group(db_session, driver)
    zone = await _zone(db_session, grp, _name())
    await _record(db_session, zone, "192.0.2.10", trashed_days=40)
    await _record(db_session, zone, "192.0.2.11", trashed_days=40)
    await _record(db_session, zone, "192.0.2.11")
    await _record(db_session, zone, "192.0.2.99", name="old", trashed_days=40)
    provider = _provider(
        monkeypatch,
        driver,
        {_WWW: {"192.0.2.10", "192.0.2.11"}, ("old", "A"): {"192.0.2.99"}},
    )

    assert await _purge(db_session) == 2
    assert provider.held == {_WWW: {"192.0.2.11"}}


@pytest.mark.parametrize("driver", ["route53", "windows_dns"])
@pytest.mark.asyncio
async def test_two_old_copies_of_a_name_are_both_deleted(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, driver: str
) -> None:
    grp, _ = await _group(db_session, driver)
    zone = await _zone(db_session, grp, _name())
    await _record(db_session, zone, "192.0.2.10", trashed_days=50)
    await _record(db_session, zone, "192.0.2.10", trashed_days=40)
    provider = _provider(monkeypatch, driver, {_WWW: {"192.0.2.10"}})

    await _purge(db_session)
    assert provider.held == {}


@pytest.mark.asyncio
async def test_a_live_cname_with_another_target_stays(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    grp, _ = await _group(db_session, "azure_dns")
    zone = await _zone(db_session, grp, _name())
    await _record(db_session, zone, "a.example.net.", rtype="CNAME", trashed_days=40)
    await _record(db_session, zone, "b.example.net.", rtype="CNAME")
    key = ("www", "CNAME")
    provider = _provider(monkeypatch, "azure_dns", {key: {"b.example.net."}})

    await _purge(db_session)
    assert provider.held == {key: {"b.example.net."}}


@pytest.mark.parametrize("driver", ["route53", "windows_dns"])
@pytest.mark.asyncio
async def test_a_name_live_in_another_view_stays_in_the_one_copy(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, driver: str
) -> None:
    grp, _ = await _group(db_session, driver)
    inside = DNSView(group_id=grp.id, name="inside", order=0)
    outside = DNSView(group_id=grp.id, name="outside", order=1)
    db_session.add_all([inside, outside])
    await db_session.flush()
    name = _name()
    z_in = await _zone(db_session, grp, name, view=inside)
    z_out = await _zone(db_session, grp, name, view=outside)
    await _record(db_session, z_in, "192.0.2.10", trashed_days=40)
    await _record(db_session, z_out, "192.0.2.10")
    provider = _provider(monkeypatch, driver, {_WWW: {"192.0.2.10"}})

    await _purge(db_session)
    assert provider.held == {_WWW: {"192.0.2.10"}}


@pytest.mark.parametrize(
    ("other_host", "left"),
    [
        ("dc2.corp.test", {_WWW: {"192.0.2.10"}}),  # one AD domain: one copy
        ("dc1.other.test", {}),  # another server altogether
    ],
)
@pytest.mark.asyncio
async def test_a_name_live_in_another_group(
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    other_host: str,
    left: dict[tuple[str, str], set[str]],
) -> None:
    grp, _ = await _group(db_session, "windows_dns")
    other, _ = await _group(db_session, "windows_dns", host=other_host)
    name = _name()
    zone = await _zone(db_session, grp, name)
    await _record(db_session, zone, "192.0.2.10", trashed_days=40)
    theirs = await _zone(db_session, other, name)
    await _record(db_session, theirs, "192.0.2.10")
    provider = _provider(monkeypatch, "windows_dns", {_WWW: {"192.0.2.10"}})

    await _purge(db_session)
    assert provider.held == left


@pytest.mark.asyncio
async def test_what_went_to_the_trash_with_its_zone_stays(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """No zone of the name is live, so the provider's copy is the one a restore
    of the trashed zone comes back to."""
    grp, _ = await _group(db_session, "windows_dns")
    zone = await _zone(db_session, grp, _name(), trashed_days=10)
    await _record(db_session, zone, "192.0.2.10", trashed_days=40)
    await _record(db_session, zone, "192.0.2.20", trashed_days=10, batch=zone.deletion_batch_id)
    provider = _provider(monkeypatch, "windows_dns", {_WWW: {"192.0.2.10", "192.0.2.20"}})

    await _purge(db_session)
    assert provider.held == {_WWW: {"192.0.2.20"}}


# ── #7274: a purged zone's sweep of the queue ────────────────────────────────


async def _waiting(
    db: AsyncSession,
) -> tuple[DNSZone, DNSZone]:
    """An expired zone in the Trash, the same name made again, and a change of
    each waiting for the server."""
    grp, server = await _group(db, "bind9")
    name = _name()
    old = await _zone(db, grp, name, trashed_days=40)
    new = await _zone(db, grp, name)
    for zone in (old, new):
        db.add(
            DNSRecordOp(
                server_id=server.id,
                zone_id=zone.id,
                zone_name=name,
                op="create",
                record={"name": "shop", "type": "A", "value": "192.0.2.21"},
                state="pending",
            )
        )
    await db.commit()
    return old, new


async def _queued_for(db: AsyncSession) -> list[uuid.UUID | None]:
    return list((await db.execute(select(DNSRecordOp.zone_id))).scalars().all())


@pytest.mark.asyncio
async def test_the_nightly_purge_keeps_what_waits_for_the_live_zone(
    db_session: AsyncSession,
) -> None:
    _old, new = await _waiting(db_session)

    assert await _purge_dns_zones(db_session, datetime.now(UTC) - timedelta(days=30)) == (1, 0)
    await db_session.commit()
    assert await _queued_for(db_session) == [new.id]


@pytest.mark.asyncio
async def test_delete_permanently_keeps_what_waits_for_the_live_zone(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    old, new = await _waiting(db_session)
    user = User(
        username=f"u7274-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.test",
        display_name="7274 admin",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    db_session.add(user)
    await db_session.commit()

    resp = await client.delete(
        f"/api/v1/admin/trash/dns_zone/{old.id}",
        headers={"Authorization": f"Bearer {create_access_token(str(user.id))}"},
    )
    assert resp.status_code == 204, resp.text
    assert await _queued_for(db_session) == [new.id]
