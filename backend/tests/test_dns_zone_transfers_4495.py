"""Per-zone zone-transfer events and their alert rules (issue #4495).

BIND9 logs every transfer it serves (``xfer-out``) or refuses (``security``);
the agent ships those lines on the query-log stream. These tests pin the line
parser, the ingest (stored rows, zone resolution, what is deliberately not
kept), the per-zone API with its permission and pagination, the retention
sweep, the two alert rules and the copilot tool.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.dns.agents import QueryLogBatch, agent_query_log_entries
from app.core.security import create_access_token, hash_password
from app.main import _BUILTIN_ROLES
from app.models.alerts import AlertEvent, AlertRule
from app.models.auth import Group, Role, User
from app.models.dns import DNSServer, DNSServerGroup, DNSServerOptions, DNSZone
from app.models.dns_zone_transfer import DNSZoneTransferEvent
from app.services import alerts as alerts_svc
from app.services.logs import bind9_parser

_MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()


def _stamp(ago: timedelta = timedelta(minutes=5)) -> str:
    t = datetime.now(UTC) - ago
    return f"{t.day:02d}-{_MONTHS[t.month - 1]}-{t.year} {t:%H:%M:%S}.100"


def _started(ip: str, port: int, zone: str, key: str | None = None, view: str | None = None) -> str:
    sig = f"/key {key}" if key else ""
    v = f" view {view}:" if view else ""
    tsig = f": TSIG {key}" if key else ""
    return (
        f"{_stamp()} xfer-out: info: client @0x7f {ip}#{port}{sig} ({zone}):{v} "
        f"transfer of '{zone}/IN': AXFR started{tsig} (serial 7)"
    )


def _ended(ip: str, port: int, zone: str) -> str:
    return (
        f"{_stamp()} xfer-out: info: client @0x7f {ip}#{port} ({zone}): "
        f"transfer of '{zone}/IN': AXFR ended: 1 messages, 6 records, 312 bytes, "
        f"0.001 secs (312000 bytes/sec) (serial 7)"
    )


def _denied(ip: str, port: int, zone: str) -> str:
    return (
        f"{_stamp()} security: error: client @0x7f {ip}#{port} ({zone}): "
        f"zone transfer '{zone}/AXFR/IN' denied"
    )


# ── the parser ────────────────────────────────────────────────────────────


def test_parser_reads_started_ended_and_denied() -> None:
    s = bind9_parser.parse_transfer_line(_started("192.0.2.5", 41234, "example.com", "xfer-key"))
    assert s is not None
    assert (s.result, s.transfer_type, s.client_ip, s.client_port) == (
        "started",
        "AXFR",
        "192.0.2.5",
        41234,
    )
    assert (s.zone_name, s.tsig_key, s.serial) == ("example.com.", "xfer-key", 7)

    e = bind9_parser.parse_transfer_line(_ended("192.0.2.5", 41234, "example.com"))
    assert e is not None
    assert (e.result, e.bytes_sent, e.serial, e.tsig_key) == ("completed", 312, 7, None)

    d = bind9_parser.parse_transfer_line(_denied("2001:db8::9", 4000, "Example.COM"))
    assert d is not None
    assert (d.result, d.transfer_type, d.client_ip, d.zone_name) == (
        "refused",
        "AXFR",
        "2001:db8::9",
        "example.com.",
    )


def test_parser_reads_view_and_failure_and_bad_request() -> None:
    v = bind9_parser.parse_transfer_line(_started("192.0.2.5", 1, "example.com", view="ext"))
    assert v is not None and v.view == "ext"
    bad = bind9_parser.parse_transfer_line(
        f"{_stamp()} client @0x7f 192.0.2.9#40000 (example.com): bad zone transfer request: "
        "'example.com/IN': non-authoritative zone (NOTAUTH)"
    )
    assert bad is not None and bad.result == "refused"
    failed = bind9_parser.parse_transfer_line(
        f"{_stamp()} client @0x7f 192.0.2.9#40000 (example.com): "
        "transfer of 'example.com/IN': send: connection reset"
    )
    assert failed is not None and failed.result == "failed"


@pytest.mark.parametrize(
    "line",
    [
        "",
        f"{_stamp()} queries: info: client @0x7f 10.0.0.1#5353 (transfer.example.com): "
        "query: transfer.example.com IN A + (10.0.0.9)",
        f"{_stamp()} notify: info: zone example.com/IN: sending notifies (serial 7)",
        f"{_stamp()} general: info: transfer of 'example.com/IN' is a rumour",
    ],
    # The lines carry the current time: without fixed ids two xdist workers
    # collect different test names.
    ids=["empty", "query", "notify", "rumour"],
)
def test_parser_ignores_everything_else(line: str) -> None:
    assert bind9_parser.parse_transfer_line(line) is None


# ── fixtures ──────────────────────────────────────────────────────────────


async def _setup(
    db: AsyncSession,
    *,
    host: str = "10.0.0.9",
    allow_transfer: list[str] | None = None,
    driver: str = "bind9",
) -> tuple[DNSServerGroup, DNSServer, DNSZone]:
    grp = DNSServerGroup(name=f"g4495-{uuid.uuid4().hex[:6]}")
    db.add(grp)
    await db.flush()
    server = DNSServer(
        group_id=grp.id,
        driver=driver,
        host=host,
        name=f"ns-{uuid.uuid4().hex[:6]}",
        is_enabled=True,
    )
    db.add(server)
    zone = DNSZone(
        group_id=grp.id,
        name=f"z{uuid.uuid4().hex[:6]}.example.",
        zone_type="primary",
        kind="forward",
        primary_ns="ns1.example.",
        admin_email="admin.example.",
        allow_transfer=allow_transfer,
    )
    db.add(zone)
    await db.flush()
    return grp, server, zone


async def _ingest(db: AsyncSession, server: DNSServer, lines: list[str]) -> dict[str, Any]:
    return dict(await agent_query_log_entries(QueryLogBatch(lines=lines), db, auth=(server, {})))


async def _event(
    db: AsyncSession,
    server: DNSServer,
    zone: DNSZone,
    *,
    result: str,
    ip: str,
    ago: timedelta = timedelta(minutes=5),
    tsig: str | None = None,
) -> None:
    db.add(
        DNSZoneTransferEvent(
            server_id=server.id,
            server_name=server.name,
            zone_id=zone.id,
            zone_name=zone.name,
            ts=datetime.now(UTC) - ago,
            client_ip=ip,
            client_port=4000,
            transfer_type="AXFR",
            result=result,
            tsig_key=tsig,
            raw="",
        )
    )
    await db.flush()


async def _user(
    db: AsyncSession, *, role: str | None = None, permissions: list[dict[str, Any]] | None = None
) -> dict[str, str]:
    tag = uuid.uuid4().hex[:8]
    user = User(
        username=f"u4495-{tag}",
        email=f"{tag}@example.test",
        display_name="u",
        hashed_password=hash_password("x"),
        is_superadmin=role is None and permissions is None,
    )
    if role is not None or permissions is not None:
        perms = list(_BUILTIN_ROLES[role][1]) if role is not None else list(permissions or [])
        r = Role(name=f"r-{tag}", description="", permissions=perms)
        g = Group(name=f"g-{tag}", description="")
        g.roles = [r]
        g.users = [user]
        db.add_all([r, g])
    db.add(user)
    await db.flush()
    return {"Authorization": f"Bearer {create_access_token(str(user.id))}"}


# ── ingest ────────────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_ingest_stores_events_against_the_zone(db_session: AsyncSession) -> None:
    _, server, zone = await _setup(db_session)
    name = zone.name.rstrip(".")
    result = await _ingest(
        db_session,
        server,
        [
            _started("192.0.2.5", 41234, name, "xfer-key"),
            _ended("192.0.2.5", 41234, name),
            _denied("192.0.2.77", 4001, name),
            _denied("192.0.2.77", 4002, "nobody-configured.example"),
        ],
    )
    assert result["transfers_inserted"] == 4
    assert result["inserted"] == 0, "transfer lines are not query rows"
    rows = {
        (r.result, str(r.client_ip)): r
        for r in (await db_session.execute(select(DNSZoneTransferEvent))).scalars()
    }
    done = rows[("completed", "192.0.2.5")]
    assert done.zone_id == zone.id and done.bytes_sent == 312
    # The ended line of a signed transfer carries the key too (checked live).
    assert done.tsig_key == "xfer-key"
    assert rows[("started", "192.0.2.5")].tsig_key == "xfer-key"
    assert rows[("refused", "192.0.2.77")].zone_id in (zone.id, None)
    unknown = (
        await db_session.execute(
            select(DNSZoneTransferEvent).where(
                DNSZoneTransferEvent.zone_name == "nobody-configured.example."
            )
        )
    ).scalar_one()
    assert unknown.zone_id is None, "a probe for an unconfigured zone is kept, unattached"


@pytest.mark.asyncio
async def test_ingest_skips_the_agents_own_loopback_transfers(db_session: AsyncSession) -> None:
    _, server, zone = await _setup(db_session)
    name = zone.name.rstrip(".")
    result = await _ingest(
        db_session,
        server,
        [
            _started("127.0.0.1", 5000, name),
            _ended("127.0.0.1", 5000, name),
            _denied("127.0.0.1", 5001, name),
        ],
    )
    assert result["transfers_inserted"] == 1
    only = (await db_session.execute(select(DNSZoneTransferEvent))).scalars().one()
    assert only.result == "refused"


@pytest.mark.asyncio
async def test_ingest_ignores_transfer_lines_from_a_driver_without_the_capability(
    db_session: AsyncSession,
) -> None:
    _, server, zone = await _setup(db_session, driver="powerdns")
    result = await _ingest(db_session, server, [_denied("192.0.2.77", 1, zone.name.rstrip("."))])
    assert result["transfers_inserted"] == 0
    assert (await db_session.execute(select(DNSZoneTransferEvent))).first() is None


# ── the zone API ──────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_zone_transfers_api_lists_filters_and_paginates(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    grp, server, zone = await _setup(db_session)
    _, server2, zone2 = await _setup(db_session)
    for i in range(5):
        await _event(
            db_session,
            server,
            zone,
            result="refused",
            ip=f"192.0.2.{10 + i}",
            ago=timedelta(minutes=i + 1),
        )
    await _event(db_session, server, zone, result="completed", ip="10.0.0.5")
    await _event(
        db_session, server, zone, result="refused", ip="192.0.2.99", ago=timedelta(days=20)
    )
    await _event(db_session, server2, zone2, result="refused", ip="192.0.2.55")
    admin = await _user(db_session)
    url = f"/api/v1/dns/groups/{grp.id}/zones/{zone.id}/transfers"

    r = await client.get(url, headers=admin, params={"hours": 24})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["total"] == 6, "the other zone's row and the 20-day-old one are out"
    assert [i["ts"] for i in body["items"]] == sorted(
        (i["ts"] for i in body["items"]), reverse=True
    )

    only = await client.get(url, headers=admin, params={"result": "completed"})
    assert [i["client_ip"] for i in only.json()["items"]] == ["10.0.0.5"]
    page = await client.get(url, headers=admin, params={"limit": 2, "offset": 4, "hours": 24})
    assert page.json()["total"] == 6 and len(page.json()["items"]) == 2
    by_ip = await client.get(url, headers=admin, params={"client_ip": "192.0.2.12"})
    assert by_ip.json()["total"] == 1

    for bad in (
        {"limit": 0},
        {"limit": 501},
        {"offset": -1},
        {"result": "bogus"},
        {"client_ip": "not-an-ip"},
    ):
        assert (await client.get(url, headers=admin, params=bad)).status_code == 422


@pytest.mark.asyncio
async def test_zone_transfers_api_permissions(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    grp, server, zone = await _setup(db_session)
    other_grp, _, _ = await _setup(db_session)
    await _event(db_session, server, zone, result="refused", ip="192.0.2.5")
    url = f"/api/v1/dns/groups/{grp.id}/zones/{zone.id}/transfers"

    nobody = await _user(db_session, permissions=[{"action": "read", "resource_type": "subnet"}])
    assert (await client.get(url, headers=nobody)).status_code == 403
    assert (await client.get(url)).status_code in (401, 403)
    viewer = await _user(db_session, role="Viewer")
    assert (await client.get(url, headers=viewer)).status_code == 200
    # A zone under another group's path is not this zone.
    wrong = f"/api/v1/dns/groups/{other_grp.id}/zones/{zone.id}/transfers"
    assert (await client.get(wrong, headers=await _user(db_session))).status_code == 404


@pytest.mark.asyncio
async def test_zone_transfers_api_trashed_zone_is_gone(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    grp, server, zone = await _setup(db_session)
    await _event(db_session, server, zone, result="refused", ip="192.0.2.5")
    zone.deleted_at = datetime.now(UTC)
    await db_session.flush()
    r = await client.get(
        f"/api/v1/dns/groups/{grp.id}/zones/{zone.id}/transfers", headers=await _user(db_session)
    )
    assert r.status_code == 404


# ── retention ─────────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_prune_keeps_thirty_days_not_the_query_log_window(db_session: AsyncSession) -> None:
    from app.tasks.prune_logs import ZONE_TRANSFER_RETENTION_DAYS, _sweep_with_session

    _, server, zone = await _setup(db_session)
    await _event(
        db_session,
        server,
        zone,
        result="refused",
        ip="192.0.2.1",
        ago=timedelta(days=ZONE_TRANSFER_RETENTION_DAYS - 2),
    )
    await _event(
        db_session,
        server,
        zone,
        result="refused",
        ip="192.0.2.2",
        ago=timedelta(days=ZONE_TRANSFER_RETENTION_DAYS + 2),
    )
    out = await _sweep_with_session(db_session)
    assert out["dns_zone_transfer_removed"] == 1
    left = (await db_session.execute(select(DNSZoneTransferEvent))).scalars().all()
    assert [str(r.client_ip) for r in left] == ["192.0.2.1"]


# ── alert rules ───────────────────────────────────────────────────────────


async def _rule(db: AsyncSession, rule_type: str, **kw: Any) -> AlertRule:
    rule = AlertRule(name=f"r-{rule_type}", rule_type=rule_type, severity="warning", **kw)
    db.add(rule)
    await db.flush()
    return rule


@pytest.mark.asyncio
async def test_refused_rule_needs_the_threshold_inside_the_window(db_session: AsyncSession) -> None:
    _, server, zone = await _setup(db_session)
    for _ in range(3):
        await _event(db_session, server, zone, result="refused", ip="192.0.2.50")
    await _event(db_session, server, zone, result="refused", ip="192.0.2.51")
    for _ in range(5):  # outside the hour
        await _event(
            db_session, server, zone, result="refused", ip="192.0.2.52", ago=timedelta(hours=3)
        )
    rule = await _rule(db_session, alerts_svc.RULE_TYPE_DNS_TRANSFER_REFUSED)
    got = await alerts_svc._matching_dns_transfer_refused_subjects(db_session, rule)
    assert [sid for sid, *_ in got] == [f"{zone.id}:192.0.2.50"]
    rule.threshold_percent = 1
    got = await alerts_svc._matching_dns_transfer_refused_subjects(db_session, rule)
    assert {sid for sid, *_ in got} == {f"{zone.id}:192.0.2.50", f"{zone.id}:192.0.2.51"}
    # A zone in the Trash raises nothing.
    zone.deleted_at = datetime.now(UTC)
    await db_session.flush()
    assert await alerts_svc._matching_dns_transfer_refused_subjects(db_session, rule) == []


@pytest.mark.asyncio
async def test_unexpected_client_rule_knows_the_expected_peers(db_session: AsyncSession) -> None:
    grp, server, zone = await _setup(
        db_session, host="10.0.0.9", allow_transfer=["192.0.2.0/24", "any"]
    )
    grp.tsig_key_name = "group-key"
    peer = DNSServer(
        group_id=grp.id, driver="bind9", host="10.0.0.10", name="ns-peer", is_enabled=True
    )
    db_session.add(peer)
    await db_session.flush()
    for ip in (
        "10.0.0.10",  # another server of the group
        "127.0.0.1",  # loopback
        "192.0.2.77",  # inside the zone's allow-transfer
    ):
        await _event(db_session, server, zone, result="completed", ip=ip)
    await _event(db_session, server, zone, result="completed", ip="203.0.113.5", tsig="group-key")
    await _event(db_session, server, zone, result="completed", ip="203.0.113.6")
    await _event(db_session, server, zone, result="refused", ip="203.0.113.7")
    await _event(
        db_session, server, zone, result="completed", ip="203.0.113.8", ago=timedelta(days=3)
    )
    rule = await _rule(db_session, alerts_svc.RULE_TYPE_DNS_TRANSFER_UNEXPECTED_CLIENT)
    got = await alerts_svc._matching_dns_transfer_unexpected_client_subjects(db_session, rule)
    assert [sid for sid, *_ in got] == [f"{zone.id}:203.0.113.6"], (
        "'any' is a keyword, not a peer; the group key, the group's servers, loopback "
        "and listed networks are expected; a refusal and a stale row are not this rule"
    )


@pytest.mark.asyncio
async def test_unexpected_client_rule_inherits_group_allow_transfer_and_acls(
    db_session: AsyncSession,
) -> None:
    from app.models.dns import DNSAcl, DNSAclEntry

    grp, server, zone = await _setup(db_session, allow_transfer=None)
    acl = DNSAcl(group_id=grp.id, name="secondaries")
    acl.entries = [DNSAclEntry(value="198.51.100.0/24", negate=False, order=0)]
    db_session.add(acl)
    db_session.add(
        DNSServerOptions(
            group_id=grp.id, allow_transfer=["secondaries"], also_notify=["203.0.113.9"]
        )
    )
    await db_session.flush()
    for ip in ("198.51.100.4", "203.0.113.9", "203.0.113.10"):
        await _event(db_session, server, zone, result="completed", ip=ip)
    rule = await _rule(db_session, alerts_svc.RULE_TYPE_DNS_TRANSFER_UNEXPECTED_CLIENT)
    got = await alerts_svc._matching_dns_transfer_unexpected_client_subjects(db_session, rule)
    assert [sid for sid, *_ in got] == [f"{zone.id}:203.0.113.10"]


@pytest.mark.asyncio
async def test_unexpected_client_rule_evaluates_with_a_named_acl_and_resolves(
    db_session: AsyncSession,
) -> None:
    """The ACL is read back from the database, not from the identity map the
    test built it in; listing the host then closes the alert."""
    from app.models.dns import DNSAcl, DNSAclEntry

    grp, server, zone = await _setup(db_session, allow_transfer=["secondaries", "any"])
    acl = DNSAcl(group_id=grp.id, name="secondaries")
    acl.entries = [DNSAclEntry(value="198.51.100.0/24", negate=False, order=0)]
    db_session.add(acl)
    for ip in ("198.51.100.4", "203.0.113.10"):
        await _event(db_session, server, zone, result="completed", ip=ip)
    rule = await _rule(
        db_session, alerts_svc.RULE_TYPE_DNS_TRANSFER_UNEXPECTED_CLIENT, enabled=True
    )
    zone_id, rule_id = zone.id, rule.id
    await db_session.commit()
    db_session.expunge_all()

    async def events() -> list[AlertEvent]:
        stmt = select(AlertEvent).where(AlertEvent.rule_id == rule_id)
        return list((await db_session.execute(stmt)).scalars().all())

    assert (await alerts_svc.evaluate_all(db_session))["opened"] == 1
    assert [e.subject_id for e in await events()] == [f"{zone_id}:203.0.113.10"]

    fresh = await db_session.get(DNSZone, zone_id)
    assert fresh is not None
    fresh.allow_transfer = ["secondaries", "any", "203.0.113.10"]
    await db_session.commit()
    db_session.expunge_all()
    assert (await alerts_svc.evaluate_all(db_session))["resolved"] == 1
    assert [e.resolved_at is not None for e in await events()] == [True]


@pytest.mark.asyncio
async def test_unexpected_client_rule_skips_the_keys_spatiumddi_generated(
    db_session: AsyncSession,
) -> None:
    """The drift report signs with a view's derived key on a group with views;
    an operator's own key stays subject to the rule."""
    from app.models.dns import DNSView
    from app.services.dns.tsig import (
        ensure_group_tsig_key,
        legacy_group_key,
        view_transfer_key,
    )

    grp, server, zone = await _setup(db_session, allow_transfer=None)
    ensure_group_tsig_key(grp)
    group_key = legacy_group_key(grp)
    assert group_key is not None
    for order, name in enumerate(("internal", "external")):
        db_session.add(DNSView(group_id=grp.id, name=name, order=order))
    await db_session.flush()
    signed = {
        "203.0.113.1": view_transfer_key(group_key, "internal").name,
        "203.0.113.2": view_transfer_key(group_key, "external").name + ".",
        "203.0.113.3": group_key.name,
        "203.0.113.4": "ops-key",
        # A view renamed or deleted since the transfer (#6064).
        "203.0.113.5": view_transfer_key(group_key, "not-a-view-here").name,
    }
    for ip, key in signed.items():
        await _event(db_session, server, zone, result="completed", ip=ip, tsig=key)
    rule = await _rule(db_session, alerts_svc.RULE_TYPE_DNS_TRANSFER_UNEXPECTED_CLIENT)
    got = await alerts_svc._matching_dns_transfer_unexpected_client_subjects(db_session, rule)
    assert [sid for sid, *_ in got] == [f"{zone.id}:203.0.113.4"]


@pytest.mark.asyncio
async def test_transfer_rules_are_seeded_disabled_and_registered() -> None:
    assert alerts_svc.RULE_TYPE_DNS_TRANSFER_REFUSED in alerts_svc.RULE_TYPES
    assert alerts_svc.RULE_TYPE_DNS_TRANSFER_UNEXPECTED_CLIENT in alerts_svc.RULE_TYPES
    assert alerts_svc._RULE_TYPE_MODULE[alerts_svc.RULE_TYPE_DNS_TRANSFER_REFUSED] == "core.dns"
    assert all(not name.startswith("_") for name, *_ in alerts_svc._DNS_TRANSFER_RULES)


# ── the copilot tool ──────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_find_zone_transfers_tool(db_session: AsyncSession) -> None:
    from app.services.ai.tools.base import REGISTRY
    from app.services.ai.tools.dns import FindZoneTransfersArgs, find_zone_transfers

    tool = REGISTRY.get("find_zone_transfers")
    assert tool is not None and tool.default_enabled is True and tool.module == "core.dns"
    _, server, zone = await _setup(db_session)
    await _event(db_session, server, zone, result="refused", ip="192.0.2.5")
    await _event(db_session, server, zone, result="completed", ip="192.0.2.6")
    user = User(
        username="u4495-tool",
        is_active=True,
        email="t@example.test",
        display_name="t",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    rows = await find_zone_transfers(
        db_session, user, FindZoneTransfersArgs(zone_id=str(zone.id), result="refused")
    )
    assert [r["client_ip"] for r in rows] == ["192.0.2.5"]
    assert (
        await find_zone_transfers(db_session, user, FindZoneTransfersArgs(zone_id="not-a-uuid"))
        == []
    )


# ── captured from a real BIND 9.20 named, not written from the docs ──────

_REAL_LOG = Path(__file__).parent / "fixtures" / "bind9_xfer_real_4495.log"


def test_parser_on_real_named_lines() -> None:
    """Allowed AXFR, AXFR-style IXFR fallback, TSIG, refusals, a request for a
    zone nobody serves, and the same under a view: every line named wrote."""
    parsed = [
        (ln, bind9_parser.parse_transfer_line(ln)) for ln in _REAL_LOG.read_text().splitlines()
    ]
    by: dict[tuple[str, str | None, str | None, str], Any] = {}
    for _, p in parsed:
        if p:
            by.setdefault((p.result, p.client_ip, p.transfer_type, p.zone_name), p)
    assert ("started", "172.31.77.11", "AXFR", "open.test.") in by
    done = by[("completed", "172.31.77.11", "AXFR", "open.test.")]
    assert (done.bytes_sent, done.serial) == (191, 7)
    assert done.ts.year == 2026 and done.ts.tzinfo is not None
    assert ("refused", "172.31.77.12", "AXFR", "open.test.") in by
    assert ("refused", "172.31.77.12", "IXFR", "open.test.") in by
    # A signed transfer carries the key on BOTH lines.
    signed = by[("completed", "172.31.77.11", "AXFR", "example.com.")]
    assert signed.tsig_key == "xfer-key" and signed.bytes_sent == 274
    nz = by[("refused", "172.31.77.11", None, "nozone.test.")]
    assert nz.serial is None
    viewed = [p for _, p in parsed if p and p.view == "ext"]
    assert {p.result for p in viewed} == {"started", "completed", "refused"}
    # The two lines that are not a transfer event are not one: the journal
    # fallback notice and a bad TSIG signature.
    skipped = [ln for ln, p in parsed if p is None]
    assert len(skipped) == 2
    assert any("falling back to AXFR" in ln for ln in skipped)
    assert any("invalid signature" in ln for ln in skipped)


@pytest.mark.asyncio
async def test_a_replayed_spool_batch_stores_nothing_twice(db_session: AsyncSession) -> None:
    """The agent re-sends a batch under the same ``batch_id`` until it is
    acknowledged; the transfer rows must not double."""
    _, server, zone = await _setup(db_session)
    name = zone.name.rstrip(".")
    lines = [_started("192.0.2.5", 41234, name), _ended("192.0.2.5", 41234, name)]
    batch = QueryLogBatch(lines=lines, batch_id=uuid.uuid4().hex)
    first = dict(await agent_query_log_entries(batch, db_session, auth=(server, {})))
    again = dict(await agent_query_log_entries(batch, db_session, auth=(server, {})))
    assert first["transfers_inserted"] == 2
    assert again.get("duplicate") is True or again.get("transfers_inserted", 0) == 0
    rows = (await db_session.execute(select(DNSZoneTransferEvent))).scalars().all()
    assert len(rows) == 2


@pytest.mark.asyncio
async def test_unexpected_client_rule_ipv4_mapped_peer_and_key_spelling(
    db_session: AsyncSession,
) -> None:
    grp, server, zone = await _setup(db_session, allow_transfer=["192.0.2.0/24"])
    grp.tsig_key_name = "Group-Key."
    await _event(db_session, server, zone, result="completed", ip="::ffff:192.0.2.9")
    await _event(db_session, server, zone, result="completed", ip="203.0.113.5", tsig="group-key")
    await _event(db_session, server, zone, result="completed", ip="::ffff:203.0.113.6")
    rule = await _rule(db_session, alerts_svc.RULE_TYPE_DNS_TRANSFER_UNEXPECTED_CLIENT)
    got = await alerts_svc._matching_dns_transfer_unexpected_client_subjects(db_session, rule)
    assert [sid for sid, *_ in got] == [f"{zone.id}:203.0.113.6"]


@pytest.mark.asyncio
async def test_an_operator_key_cannot_take_the_view_key_prefix(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """What lets the rule recognise a view key by its name alone (#6064)."""
    grp, _, _ = await _setup(db_session)
    headers = await _user(db_session)
    await db_session.commit()
    resp = await client.post(
        f"/api/v1/dns/groups/{grp.id}/tsig-keys",
        json={"name": "spatium_xfr_0123456789abcdef"},
        headers=headers,
    )
    assert resp.status_code == 422, resp.text


@pytest.mark.asyncio
async def test_unexpected_client_rule_knows_the_old_groups_key_after_a_server_move(
    db_session: AsyncSession,
) -> None:
    old, _, _ = await _setup(db_session)
    old.tsig_key_name = "spatium-old"
    _, server, zone = await _setup(db_session, allow_transfer=None)
    await _event(db_session, server, zone, result="completed", ip="203.0.113.5", tsig="spatium-old")
    rule = await _rule(db_session, alerts_svc.RULE_TYPE_DNS_TRANSFER_UNEXPECTED_CLIENT)
    assert (
        await alerts_svc._matching_dns_transfer_unexpected_client_subjects(db_session, rule) == []
    )


@pytest.mark.asyncio
async def test_unexpected_client_rule_drops_a_zone_deleted_for_good(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """The row outlives the zone and its allow-transfer list, so a host only
    that list allowed must not be judged by the group's lists alone (#6064)."""
    grp, server, zone = await _setup(db_session, allow_transfer=["192.0.2.50"])
    await _event(db_session, server, zone, result="completed", ip="192.0.2.50")
    await _event(db_session, server, zone, result="completed", ip="203.0.113.5")
    rule = await _rule(db_session, alerts_svc.RULE_TYPE_DNS_TRANSFER_UNEXPECTED_CLIENT)
    headers = await _user(db_session)
    zone_id, group_id = zone.id, grp.id
    await db_session.commit()

    async def subjects() -> list[str]:
        got = await alerts_svc._matching_dns_transfer_unexpected_client_subjects(db_session, rule)
        return [sid for sid, *_ in got]

    assert await subjects() == [f"{zone_id}:203.0.113.5"]
    resp = await client.delete(
        f"/api/v1/dns/groups/{group_id}/zones/{zone_id}?permanent=true", headers=headers
    )
    assert resp.status_code == 204, resp.text
    assert await subjects() == []
    # The rows themselves are kept.
    rows = (await db_session.execute(select(DNSZoneTransferEvent))).scalars().all()
    assert [r.zone_id for r in rows] == [None, None]


@pytest.mark.asyncio
async def test_unexpected_client_rule_still_reads_zones_served_without_a_zone_row(
    db_session: AsyncSession,
) -> None:
    """The catalog zone and a blocklist's RPZ zones never have a zone id, and a
    name a current zone holds is still judged."""
    grp, server, zone = await _setup(db_session, allow_transfer=None)
    grp.catalog_zone_name = "catalog.spatium.invalid."
    names = [
        "catalog.spatium.invalid.",
        "spatium-blocklist.rpz.",
        "spatium-blocklist-internal.rpz.",
        zone.name,
        "gone.example.",
    ]
    for name in names:
        db_session.add(
            DNSZoneTransferEvent(
                server_id=server.id,
                server_name=server.name,
                zone_name=name,
                ts=datetime.now(UTC) - timedelta(minutes=5),
                client_ip="203.0.113.5",
                result="completed",
                raw="",
            )
        )
    await db_session.flush()
    rule = await _rule(db_session, alerts_svc.RULE_TYPE_DNS_TRANSFER_UNEXPECTED_CLIENT)
    got = await alerts_svc._matching_dns_transfer_unexpected_client_subjects(db_session, rule)
    assert sorted(sid for sid, *_ in got) == sorted(f"name:{n}:203.0.113.5" for n in names[:-1])
