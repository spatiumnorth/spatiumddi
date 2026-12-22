"""Drift and Sync with Servers compare each copy of a zone with what that view
is meant to serve (#6024).

The fake server answers each transfer with the records the real agent bundle
renders into the view the signing key selects, so "meant to serve" here is the
product's own answer and not a second copy of the rule in the test.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.crypto import encrypt_str
from app.drivers.dns.base import RecordData
from app.models.dns import DNSRecord, DNSRecordOp, DNSServer, DNSServerGroup, DNSView, DNSZone
from app.models.ownership import Site
from app.services.dns import drift as drift_mod
from app.services.dns import pull_from_server as pull_mod
from app.services.dns.agent_config import build_config_bundle
from tests.test_dns_pool_geo_steering import _pool_with_members

_SECRET = "c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0MDE="
_CLIENTS = ["203.0.113.0/24"]


class _BundleServer:
    """A BIND9 that has applied its bundle. ``lose`` drops ``(view, value)``
    pairs from a copy; ``broken`` views refuse the transfer."""

    def __init__(self, bundle: dict[str, Any]) -> None:
        self.view_of_key = {v["transfer_key"]["name"]: v["name"] for v in bundle.get("views") or []}
        self.copies = {z.get("view_name"): z["records"] for z in bundle["zones"]}
        self.lose: set[tuple[str | None, str]] = set()
        self.broken: set[str] = set()

    def capabilities(self) -> dict[str, Any]:
        return {"record_types": ["A", "AAAA"]}

    async def pull_zone_records(
        self, server: Any, zone_name: str, *, tsig: Any = None, **_: Any
    ) -> list[RecordData]:
        view = self.view_of_key.get(tsig.name)
        if view in self.broken:
            raise RuntimeError("transfer refused")
        return [
            RecordData(name=r["name"], record_type=r["type"], value=r["value"], ttl=r["ttl"])
            for r in self.copies[view]
            if (view, r["value"]) not in self.lose
        ]


async def _group(db: AsyncSession) -> tuple[DNSServerGroup, DNSServer, DNSZone]:
    group = DNSServerGroup(
        name=f"g-{uuid.uuid4().hex[:6]}",
        tsig_key_name="spatium-test",
        tsig_key_secret_encrypted=encrypt_str(_SECRET),
    )
    db.add(group)
    await db.flush()
    server = DNSServer(
        group_id=group.id,
        name=f"ns-{uuid.uuid4().hex[:6]}",
        driver="bind9",
        host="10.0.0.53",
        port=53,
        is_enabled=True,
        is_primary=True,
        agent_id=uuid.uuid4(),
    )
    db.add(server)
    zone = DNSZone(group_id=group.id, name="geo.example.test.", zone_type="primary", kind="forward")
    db.add(zone)
    await db.flush()
    return group, server, zone


async def _serve(
    db: AsyncSession, server: DNSServer, zone: DNSZone, monkeypatch: Any
) -> _BundleServer:
    # Past the grace, so a missing record is the server's fault (#3198).
    zone.modified_at = datetime.now(UTC) - timedelta(seconds=600)
    await db.commit()
    fake = _BundleServer(await build_config_bundle(db, server))
    await db.commit()
    for mod in (drift_mod, pull_mod):
        monkeypatch.setattr(mod, "get_driver", lambda _d: fake)
    return fake


async def _drift(db: AsyncSession, group: DNSServerGroup, zone: DNSZone) -> Any:
    report = await drift_mod.compute_zone_drift(db, group_id=group.id, zone=zone)
    (entry,) = report.servers
    return report, entry


def _missing(entry: Any) -> set[str]:
    return {r.value for r in entry.missing_on_server}


async def _ops(db: AsyncSession) -> list[str]:
    ops = (await db.execute(select(DNSRecordOp))).scalars().all()
    return sorted(o.record["value"] for o in ops)


@pytest.mark.parametrize("all_geo", [False, True])
async def test_a_client_limited_member_is_not_drift(
    db_session: AsyncSession, monkeypatch: Any, all_geo: bool
) -> None:
    group, server, zone = await _group(db_session)
    members = [{"address": "192.0.2.81", "serving_cidrs": _CLIENTS}]
    if not all_geo:
        members.append({"address": "192.0.2.80"})
    await _pool_with_members(db_session, group, zone, members)
    await _serve(db_session, server, zone, monkeypatch)

    report, entry = await _drift(db_session, group, zone)

    assert (entry.status, entry.drift_count) == ("ok", 0), entry
    assert entry.in_sync == len(members)
    assert report.warnings == []


async def test_sync_pushes_nothing_for_a_client_limited_member(
    db_session: AsyncSession, monkeypatch: Any
) -> None:
    group, server, zone = await _group(db_session)
    await _pool_with_members(
        db_session,
        group,
        zone,
        [{"address": "192.0.2.80"}, {"address": "192.0.2.81", "serving_cidrs": _CLIENTS}],
    )
    await _serve(db_session, server, zone, monkeypatch)
    await db_session.execute(DNSRecordOp.__table__.delete())
    serial = zone.last_serial

    result = await pull_mod.sync_zone_with_server(db_session, zone)

    assert (result.push.pushed, result.pull.imported) == (0, 0)
    assert result.push.already_matched == 2
    assert await _ops(db_session) == []
    assert zone.last_serial == serial


@pytest.mark.parametrize(
    ("view", "lost"),
    [
        ("spatium-geo-default", "192.0.2.80"),  # the shared member, first view
        ("spatium-geo-1", "192.0.2.80"),  # the shared member, the clients' view
        ("spatium-geo-1", "192.0.2.81"),  # the limited member, its only view
    ],
)
async def test_a_record_really_missing_from_a_view_is_reported_and_pushed(
    db_session: AsyncSession, monkeypatch: Any, view: str, lost: str
) -> None:
    group, server, zone = await _group(db_session)
    await _pool_with_members(
        db_session,
        group,
        zone,
        [
            {"address": "192.0.2.80"},
            {"address": "192.0.2.81", "serving_cidrs": _CLIENTS},
            # A second client network gives the zone a second geo view.
            {"address": "192.0.2.82", "serving_cidrs": ["198.51.100.0/24"]},
        ],
    )
    fake = await _serve(db_session, server, zone, monkeypatch)
    # Geo views are numbered by their sorted networks: 198.51.100 is geo-1.
    view_of = {"spatium-geo-1": "spatium-geo-2"}.get(view, view)
    fake.lose.add((view_of, lost))
    await db_session.execute(DNSRecordOp.__table__.delete())

    _report, entry = await _drift(db_session, group, zone)
    assert (entry.status, _missing(entry)) == ("behind", {lost}), entry

    result = await pull_mod.sync_zone_with_server(db_session, zone)
    assert [r["value"] for r in result.push.pushed_records] == [lost]


async def test_a_view_that_cannot_be_read_is_named(
    db_session: AsyncSession, monkeypatch: Any
) -> None:
    group, server, zone = await _group(db_session)
    await _pool_with_members(
        db_session,
        group,
        zone,
        [{"address": "192.0.2.80"}, {"address": "192.0.2.81", "serving_cidrs": _CLIENTS}],
    )
    fake = await _serve(db_session, server, zone, monkeypatch)
    fake.broken.add("spatium-geo-1")

    report, entry = await _drift(db_session, group, zone)

    # Not "ok": that would claim the records served only there are served.
    assert entry.status == "error"
    assert "spatium-geo-1" in (entry.error or "") and "transfer refused" in entry.error
    (warning,) = report.warnings
    assert "spatium-geo-1" in warning and "not checked" in warning
    result = await pull_mod.sync_zone_with_server(db_session, zone)
    assert result.push.pushed == 0


async def test_an_extra_record_in_another_views_copy_is_reported(
    db_session: AsyncSession, monkeypatch: Any
) -> None:
    group, server, zone = await _group(db_session)
    await _pool_with_members(
        db_session,
        group,
        zone,
        [{"address": "192.0.2.80"}, {"address": "192.0.2.81", "serving_cidrs": _CLIENTS}],
    )
    fake = await _serve(db_session, server, zone, monkeypatch)
    fake.copies["spatium-geo-1"].append(
        {"name": "stale", "type": "A", "value": "192.0.2.99", "ttl": 30}
    )

    report, entry = await _drift(db_session, group, zone)

    assert entry.status == "drift", entry
    assert [r.value for r in entry.extra_on_server] == ["192.0.2.99"]
    assert any("spatium-geo-1" in w for w in report.warnings)


async def test_a_record_scoped_to_another_operator_view_is_not_drift(
    db_session: AsyncSession, monkeypatch: Any
) -> None:
    group, server, zone = await _group(db_session)
    views = [
        DNSView(group_id=group.id, name="internal", match_clients=["10.0.0.0/8"], order=1),
        DNSView(group_id=group.id, name="external", match_clients=["any"], order=2),
    ]
    db_session.add_all(views)
    await db_session.flush()
    for view, name, value in zip(views, ("in", "out"), ("10.0.0.1", "192.0.2.1"), strict=True):
        db_session.add(
            DNSRecord(zone_id=zone.id, view_id=view.id, name=name, record_type="A", value=value)
        )
    fake = await _serve(db_session, server, zone, monkeypatch)

    report, entry = await _drift(db_session, group, zone)
    assert (entry.status, entry.drift_count, entry.in_sync) == ("ok", 0, 2), entry
    assert report.warnings == []
    assert (await pull_mod.sync_zone_with_server(db_session, zone)).push.pushed == 0

    fake.lose.add(("external", "192.0.2.1"))
    _report, entry = await _drift(db_session, group, zone)
    assert (entry.status, _missing(entry)) == ("behind", {"192.0.2.1"})


async def test_a_member_of_a_site_with_no_networks_is_neither_missing_nor_pushed(
    db_session: AsyncSession, monkeypatch: Any
) -> None:
    group, server, zone = await _group(db_session)
    site = Site(name="empty-site")
    db_session.add(site)
    await db_session.flush()
    await _pool_with_members(
        db_session,
        group,
        zone,
        [{"address": "192.0.2.80"}, {"address": "192.0.2.90", "site_id": site.id}],
    )
    await _serve(db_session, server, zone, monkeypatch)

    _report, entry = await _drift(db_session, group, zone)

    assert (entry.status, entry.drift_count) == ("ok", 0), entry
    result = await pull_mod.sync_zone_with_server(db_session, zone)
    assert result.push.pushed == 0
