"""Scheduled Certificate Transparency watch (issue #4735).

Drives the engine with a fake provider (no socket), the crt.sh provider with a
mock transport, the router over HTTP (RBAC, pagination, module gate), and the
beat task body.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

import httpx
import pytest
import pytest_asyncio
from httpx import AsyncClient
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.safe_fetch import FetchRefusedError, safe_get_text
from app.core.security import create_access_token, hash_password
from app.models.alerts import AlertEvent, AlertRule
from app.models.audit import AuditLog
from app.models.auth import Group, Role, User
from app.models.ct_watch import CTWatchAllowedIssuer, CTWatchCertificate, CTWatchDomain
from app.models.dns import DNSServerGroup, DNSZone
from app.models.feature_module import FeatureModule
from app.models.settings import PlatformSettings
from app.services import alerts, feature_modules
from app.services.ct_watch import engine
from app.services.ct_watch.provider import (
    CrtShProvider,
    CTEntry,
    CTFetchError,
    parse_crt_sh,
)
from app.tasks import ct_watch as ct_task

pytestmark = pytest.mark.asyncio

LE = "C=US, O=Let's Encrypt, CN=R11"
ROGUE = "C=US, O=Shady CA, CN=Shady Issuing CA"


@pytest_asyncio.fixture(autouse=True)
async def _module_on(db_session: AsyncSession):
    feature_modules.invalidate_cache()
    db_session.add(FeatureModule(id="security.ct_watch", enabled=True))
    await db_session.commit()
    feature_modules.invalidate_cache()
    yield
    feature_modules.invalidate_cache()


def _entry(serial: str, issuer: str = LE, name: str = "www.example.com") -> CTEntry:
    now = datetime.now(UTC)
    return CTEntry(
        ct_entry_id=int(serial, 16) if serial.isalnum() else None,
        serial_number=serial,
        issuer_name=issuer,
        common_name=name,
        sans=(name,),
        not_before=now - timedelta(days=1),
        not_after=now + timedelta(days=89),
        logged_at=now,
    )


class FakeProvider:
    def __init__(self, entries: list[CTEntry] | None = None, error: str | None = None) -> None:
        self.entries = entries or []
        self.error = error
        self.calls: list[str] = []

    async def fetch(self, domain: str) -> list[CTEntry]:
        self.calls.append(domain)
        if self.error:
            raise CTFetchError(self.error)
        return list(self.entries)


async def _rule(db: AsyncSession, *, enabled: bool = True) -> AlertRule:
    rule = AlertRule(
        name="ct",
        rule_type=alerts.RULE_TYPE_CT_UNEXPECTED_CERT,
        severity="warning",
        enabled=enabled,
        notify_syslog=False,
        notify_webhook=False,
        notify_smtp=False,
    )
    db.add(rule)
    await db.flush()
    return rule


async def _watch(db: AsyncSession, domain: str = "example.com") -> CTWatchDomain:
    w = CTWatchDomain(domain=domain, interval_hours=24)
    db.add(w)
    await db.flush()
    return w


async def _events(db: AsyncSession) -> list[AlertEvent]:
    return list((await db.execute(select(AlertEvent))).scalars().all())


# ── engine ───────────────────────────────────────────────────────────


async def test_first_run_baselines_without_alerting(db_session: AsyncSession):
    await _rule(db_session)
    w = await _watch(db_session)
    prov = FakeProvider([_entry("aa01", ROGUE), _entry("aa02", LE)])

    res = await engine.check_domain(db_session, w, prov)
    await db_session.commit()

    assert res.ok and res.baselined and res.alerts_opened == 0
    assert await _events(db_session) == []
    certs = (await db_session.execute(select(CTWatchCertificate))).scalars().all()
    assert len(certs) == 2 and all(c.baseline and c.alerted_at is None for c in certs)
    assert w.baselined_at is not None and w.last_error is None
    assert w.next_check_at is not None and w.next_check_at > datetime.now(UTC) + timedelta(hours=23)


async def test_new_unexpected_cert_alerts_once_and_allowed_issuer_does_not(
    db_session: AsyncSession,
):
    await _rule(db_session)
    db_session.add(CTWatchAllowedIssuer(pattern="let's encrypt"))
    w = await _watch(db_session)
    prov = FakeProvider([_entry("aa01", LE)])
    await engine.check_domain(db_session, w, prov)  # baseline
    prov.entries = [_entry("aa01", LE), _entry("aa02", LE), _entry("aa03", ROGUE)]

    res = await engine.check_domain(db_session, w, prov)
    await db_session.commit()

    assert res.new_certs == 2 and res.alerts_opened == 1
    evs = await _events(db_session)
    assert len(evs) == 1
    assert evs[0].subject_type == "ct_certificate"
    assert "Shady CA" in evs[0].message and "example.com" in evs[0].message
    rogue = await db_session.scalar(
        select(CTWatchCertificate).where(CTWatchCertificate.serial_number == "aa03")
    )
    assert rogue is not None and rogue.alerted_at is not None and not rogue.baseline
    allowed = await db_session.scalar(
        select(CTWatchCertificate).where(CTWatchCertificate.serial_number == "aa02")
    )
    assert allowed is not None and allowed.alerted_at is None

    # Idempotent: the same answer again stores nothing and alerts nothing.
    again = await engine.check_domain(db_session, w, prov)
    await db_session.commit()
    assert again.new_certs == 0 and again.alerts_opened == 0
    assert len(await _events(db_session)) == 1
    assert await db_session.scalar(select(func.count()).select_from(CTWatchCertificate)) == 3


async def test_disabled_rule_records_without_alerting(db_session: AsyncSession):
    await _rule(db_session, enabled=False)
    w = await _watch(db_session)
    prov = FakeProvider([])
    await engine.check_domain(db_session, w, prov)
    prov.entries = [_entry("aa09", ROGUE)]
    res = await engine.check_domain(db_session, w, prov)
    await db_session.commit()
    assert res.new_certs == 1 and res.alerts_opened == 0
    assert await _events(db_session) == []


async def test_failure_keeps_last_good_state_and_backs_off(db_session: AsyncSession):
    await _rule(db_session)
    w = await _watch(db_session)
    await engine.check_domain(db_session, w, FakeProvider([_entry("aa01")]))
    baselined = w.baselined_at
    now = datetime.now(UTC)

    res = await engine.check_domain(
        db_session, w, FakeProvider(error="CT search service unavailable: HTTP 429"), now=now
    )
    await db_session.commit()

    assert not res.ok
    assert w.last_error == "CT search service unavailable: HTTP 429"
    assert w.consecutive_failures == 1
    assert w.baselined_at == baselined
    assert w.next_check_at == now + timedelta(minutes=15)
    assert await db_session.scalar(select(func.count()).select_from(CTWatchCertificate)) == 1
    # Backoff grows but never passes the normal interval.
    for n, minutes in ((2, 30), (3, 60), (20, 24 * 60)):
        assert engine.next_check_after_failure(n, 24, now) == now + timedelta(minutes=minutes)


async def test_failed_first_run_does_not_baseline_so_next_success_is_silent(
    db_session: AsyncSession,
):
    await _rule(db_session)
    w = await _watch(db_session)
    await engine.check_domain(db_session, w, FakeProvider(error="down"))
    assert w.baselined_at is None
    res = await engine.check_domain(db_session, w, FakeProvider([_entry("aa01", ROGUE)]))
    assert res.baselined and res.alerts_opened == 0
    assert w.consecutive_failures == 0 and w.last_error is None


async def test_issuer_allowed_matching():
    assert engine.issuer_allowed(LE, ["let's encrypt"])
    assert not engine.issuer_allowed(ROGUE, ["Let's Encrypt"])
    assert not engine.issuer_allowed(LE, [])
    assert not engine.issuer_allowed(LE, ["  "])


# ── provider ─────────────────────────────────────────────────────────


def _row(**kw):
    base = {
        "id": 111,
        "issuer_name": LE,
        "common_name": "www.example.com",
        "name_value": "www.example.com\nexample.com",
        "serial_number": "ABCD01",
        "not_before": "2026-12-01T00:00:00",
        "not_after": "2027-03-01T00:00:00",
        "entry_timestamp": "2026-12-01T01:02:03.456",
    }
    base.update(kw)
    return base


async def test_parse_crt_sh_filters_lookalikes_dedupes_and_parses_times():
    raw = [
        _row(),
        _row(id=112),  # same (issuer, serial): one cert logged twice
        _row(
            id=113, serial_number="EE02", name_value="notexample.com", common_name="notexample.com"
        ),
        _row(id=114, serial_number="EE03", name_value="*.example.com", common_name="*.example.com"),
        "junk",
        _row(id=115, serial_number=""),
    ]
    entries = parse_crt_sh(raw, "example.com")
    assert {e.serial_number for e in entries} == {"abcd01", "ee03"}
    first = next(e for e in entries if e.serial_number == "abcd01")
    assert first.not_after == datetime(2027, 3, 1, tzinfo=UTC)
    assert first.sans == ("example.com", "www.example.com")


async def test_parse_crt_sh_rejects_non_list():
    with pytest.raises(CTFetchError):
        parse_crt_sh({"error": "x"}, "example.com")


async def test_crtsh_provider_sends_domain_through_safe_fetch(monkeypatch: pytest.MonkeyPatch):
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json=[_row()])

    monkeypatch.setattr("app.core.safe_fetch.assert_safe_target", lambda *a, **k: None)
    entries = await CrtShProvider(transport=httpx.MockTransport(handler)).fetch("example.com")
    assert len(seen) == 1
    assert seen[0].url.host == "crt.sh"
    assert seen[0].url.params["q"] == "%.example.com"
    assert seen[0].url.params["output"] == "json"
    assert [e.serial_number for e in entries] == ["abcd01"]


@pytest.mark.parametrize("status", [429, 502, 504])
async def test_crtsh_provider_maps_http_failure_to_fixed_message(
    monkeypatch: pytest.MonkeyPatch, status: int
):
    monkeypatch.setattr("app.core.safe_fetch.assert_safe_target", lambda *a, **k: None)
    prov = CrtShProvider(transport=httpx.MockTransport(lambda r: httpx.Response(status)))
    with pytest.raises(CTFetchError) as exc:
        await prov.fetch("example.com")
    assert str(exc.value) == f"CT search service unavailable: HTTP {status}"


async def test_safe_get_text_refuses_body_over_cap(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr("app.core.safe_fetch.assert_safe_target", lambda *a, **k: None)
    transport = httpx.MockTransport(lambda r: httpx.Response(200, content=b"x" * 5000))
    with pytest.raises(FetchRefusedError):
        await safe_get_text("https://crt.sh/", label="t", transport=transport, max_bytes=1000)
    ok = await safe_get_text("https://crt.sh/", label="t", transport=transport, max_bytes=5000)
    assert len(ok) == 5000


async def test_provider_malformed_json_is_a_lookup_failure(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr("app.core.safe_fetch.assert_safe_target", lambda *a, **k: None)
    prov = CrtShProvider(
        transport=httpx.MockTransport(lambda r: httpx.Response(200, text="<html>nope"))
    )
    with pytest.raises(CTFetchError):
        await prov.fetch("example.com")


# ── API ──────────────────────────────────────────────────────────────


async def _user(db: AsyncSession, permissions: list[dict] | None, *, superadmin=False):
    user = User(
        username=f"u-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@t.io",
        display_name="u",
        hashed_password=hash_password("x"),
        is_superadmin=superadmin,
    )
    user.groups = []
    if permissions:
        role = Role(name=f"r-{uuid.uuid4().hex[:8]}", permissions=permissions)
        group = Group(name=f"g-{uuid.uuid4().hex[:8]}")
        group.roles = [role]
        user.groups = [group]
        db.add_all([role, group])
    db.add(user)
    await db.flush()
    await db.commit()
    return {"Authorization": f"Bearer {create_access_token(str(user.id))}"}


async def test_api_crud_audit_and_validation(client: AsyncClient, db_session: AsyncSession):
    h = await _user(db_session, None, superadmin=True)

    r = await client.post("/api/v1/ct-watch/domains", json={"domain": "Example.COM."}, headers=h)
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["domain"] == "example.com" and body["interval_hours"] == 24
    assert body["baselined_at"] is None

    dup = await client.post("/api/v1/ct-watch/domains", json={"domain": "example.com"}, headers=h)
    assert dup.status_code == 409
    for bad in ("com", "1.0.168.192.in-addr.arpa", ""):
        r = await client.post("/api/v1/ct-watch/domains", json={"domain": bad}, headers=h)
        assert r.status_code == 422, bad
    r = await client.post(
        "/api/v1/ct-watch/domains", json={"domain": "a.example.org", "interval_hours": 0}, headers=h
    )
    assert r.status_code == 422

    did = body["id"]
    r = await client.put(f"/api/v1/ct-watch/domains/{did}", json={"enabled": False}, headers=h)
    assert r.status_code == 200 and r.json()["enabled"] is False
    r = await client.post(f"/api/v1/ct-watch/domains/{did}/check-now", headers=h)
    assert r.status_code == 200 and r.json()["next_check_at"] is not None

    r = await client.post(
        "/api/v1/ct-watch/allowed-issuers", json={"pattern": "Let's Encrypt"}, headers=h
    )
    assert r.status_code == 201
    iid = r.json()["id"]
    r = await client.post(
        "/api/v1/ct-watch/allowed-issuers", json={"pattern": "let's encrypt"}, headers=h
    )
    assert r.status_code == 409
    assert (await client.get("/api/v1/ct-watch/allowed-issuers", headers=h)).json()["total"] == 1
    assert (
        await client.delete(f"/api/v1/ct-watch/allowed-issuers/{iid}", headers=h)
    ).status_code == 204
    assert (await client.delete(f"/api/v1/ct-watch/domains/{did}", headers=h)).status_code == 204
    assert (await client.delete(f"/api/v1/ct-watch/domains/{did}", headers=h)).status_code == 404

    actions = (
        (
            await db_session.execute(
                select(AuditLog.action).where(AuditLog.resource_type == "ct_watch")
            )
        )
        .scalars()
        .all()
    )
    assert sorted(actions) == sorted(
        ["create", "update", "check-now", "create", "delete", "delete"]
    )


async def test_api_requires_permission(client: AsyncClient, db_session: AsyncSession):
    nobody = await _user(db_session, [{"action": "read", "resource_type": "subnet"}])
    reader = await _user(db_session, [{"action": "read", "resource_type": "tls_cert"}])
    for path in ("domains", "certificates", "allowed-issuers", "summary"):
        r = await client.get(f"/api/v1/ct-watch/{path}", headers=nobody)
        assert r.status_code == 403, path
        assert (await client.get(f"/api/v1/ct-watch/{path}", headers=reader)).status_code == 200
    assert (
        await client.post(
            "/api/v1/ct-watch/domains", json={"domain": "example.com"}, headers=reader
        )
    ).status_code == 403
    assert (
        await client.post(
            "/api/v1/ct-watch/allowed-issuers", json={"pattern": "abc"}, headers=reader
        )
    ).status_code == 403


async def test_api_404_when_module_off(client: AsyncClient, db_session: AsyncSession):
    h = await _user(db_session, None, superadmin=True)
    fm = await db_session.get(FeatureModule, "security.ct_watch")
    assert fm is not None
    fm.enabled = False
    await db_session.commit()
    feature_modules.invalidate_cache()
    assert (await client.get("/api/v1/ct-watch/domains", headers=h)).status_code == 404


async def test_api_from_zones_watches_only_ticked_zones(
    client: AsyncClient, db_session: AsyncSession
):
    h = await _user(db_session, None, superadmin=True)
    grp = DNSServerGroup(name=f"g-{uuid.uuid4().hex[:6]}")
    db_session.add(grp)
    await db_session.flush()
    zones = [
        DNSZone(group_id=grp.id, name=n, zone_type="primary", kind="forward")
        for n in ("ticked.example.", "other.example.", "10.in-addr.arpa.")
    ]
    db_session.add_all(zones)
    await db_session.commit()

    r = await client.post(
        "/api/v1/ct-watch/domains/from-zones",
        json={"zone_ids": [str(zones[0].id), str(zones[2].id)]},
        headers=h,
    )
    assert r.status_code == 201, r.text
    assert [d["domain"] for d in r.json()["items"]] == ["ticked.example"]
    assert r.json()["items"][0]["dns_zone_id"] == str(zones[0].id)
    listed = (await client.get("/api/v1/ct-watch/domains", headers=h)).json()
    assert [d["domain"] for d in listed["items"]] == ["ticked.example"]  # nothing auto-added

    # Needs zone read as well as ct-watch write.
    no_zone = await _user(db_session, [{"action": "write", "resource_type": "tls_cert"}])
    r = await client.post(
        "/api/v1/ct-watch/domains/from-zones",
        json={"zone_ids": [str(zones[1].id)]},
        headers=no_zone,
    )
    assert r.status_code == 403


async def test_api_lists_paginate_and_flag_allowed_issuer(
    client: AsyncClient, db_session: AsyncSession
):
    h = await _user(db_session, None, superadmin=True)
    w = await _watch(db_session)
    db_session.add(CTWatchAllowedIssuer(pattern="Let's Encrypt"))
    now = datetime.now(UTC)
    for i in range(5):
        db_session.add(
            CTWatchCertificate(
                watch_domain_id=w.id,
                serial_number=f"0{i}",
                issuer_name=LE if i % 2 == 0 else ROGUE,
                sans_json=["www.example.com"],
                first_seen_at=now - timedelta(minutes=i),
            )
        )
    await db_session.commit()

    page = (await client.get("/api/v1/ct-watch/certificates?limit=2&offset=2", headers=h)).json()
    assert page["total"] == 5 and len(page["items"]) == 2 and page["offset"] == 2
    assert [c["serial_number"] for c in page["items"]] == ["02", "03"]
    assert [c["issuer_allowed"] for c in page["items"]] == [True, False]
    assert (
        await client.get("/api/v1/ct-watch/certificates?limit=501", headers=h)
    ).status_code == 422
    s = (await client.get("/api/v1/ct-watch/summary", headers=h)).json()
    assert s["certificates"] == 5 and s["unexpected_certificates"] == 2 and s["domains"] == 1


# ── task ─────────────────────────────────────────────────────────────


async def test_task_runs_due_domains_with_cap_and_skips_not_due(db_session: AsyncSession):
    await _rule(db_session)
    now = datetime.now(UTC)
    due = [CTWatchDomain(domain=f"d{i}.example.com") for i in range(5)]
    later = CTWatchDomain(domain="later.example.com", next_check_at=now + timedelta(hours=5))
    paused = CTWatchDomain(domain="paused.example.com", enabled=False)
    db_session.add_all([*due, later, paused])
    await db_session.commit()

    prov = FakeProvider([_entry("aa01", name="x.example.com")])
    out = await ct_task._run_async(prov, pause=0)

    assert out["status"] == "ran" and out["checked"] == 3 and len(prov.calls) == 3
    assert "later.example.com" not in prov.calls and "paused.example.com" not in prov.calls
    # The next tick takes the remaining due domains.
    out2 = await ct_task._run_async(prov, pause=0)
    assert out2["checked"] == 2


async def test_task_does_nothing_in_maintenance_mode(db_session: AsyncSession):
    await _watch(db_session)
    ps = await db_session.get(PlatformSettings, 1)
    if ps is None:
        ps = PlatformSettings(id=1)
        db_session.add(ps)
    ps.maintenance_mode_enabled = True
    await db_session.commit()
    prov = FakeProvider([])
    out = await ct_task._run_async(prov, pause=0)
    assert out == {"status": "maintenance"} and prov.calls == []


async def test_task_failure_is_recorded_and_other_domains_still_run(db_session: AsyncSession):
    await _rule(db_session)
    db_session.add_all(
        [CTWatchDomain(domain="a.example.com"), CTWatchDomain(domain="b.example.com")]
    )
    await db_session.commit()

    class Flaky(FakeProvider):
        async def fetch(self, domain: str) -> list[CTEntry]:
            if domain == "a.example.com":
                raise CTFetchError("CT search service unavailable: HTTP 429")
            return await super().fetch(domain)

    out = await ct_task._run_async(Flaky([]), pause=0)
    assert out["checked"] == 2 and out["failed"] == 1
    a = await db_session.scalar(
        select(CTWatchDomain).where(CTWatchDomain.domain == "a.example.com")
    )
    await db_session.refresh(a)
    assert a.last_error and a.consecutive_failures == 1


async def test_task_is_module_gated_and_scheduled_at_most_hourly():
    from app.celery_app import celery_app

    assert getattr(ct_task.check_due_domains.run, "__module_gate__", None) == "security.ct_watch"
    entry = celery_app.conf.beat_schedule["ct-watch-check"]
    assert entry["task"] == "app.tasks.ct_watch.check_due_domains"
    assert entry["schedule"].run_every.total_seconds() <= 3600


async def test_mcp_tools_registered_enabled_and_module_tagged():
    import app.services.ai.tools  # noqa: F401
    from app.services.ai.tools.base import REGISTRY

    for name in ("find_ct_watch_domains", "find_ct_certificates"):
        tool = REGISTRY.get(name)
        assert tool is not None
        assert tool.default_enabled is True
        assert tool.module == "security.ct_watch"
    assert REGISTRY.get("propose_add_ct_watch_domain") is None


async def test_parse_crt_sh_real_response_shape_without_entry_timestamp():
    """Rows as crt.sh really returns them: no ``entry_timestamp``, naive
    ``not_before``, wildcard + apex SANs newline-joined, the same serial on a
    precert and a leaf row. Newest-first ordering falls back to the row id."""
    base = {
        "issuer_ca_id": 413868,
        "issuer_name": "C=US, O=SSL Corporation, CN=Cloudflare TLS Issuing ECC CA 3",
        "common_name": "example.com",
        "name_value": "*.example.com\nexample.com",
        "not_before": "2026-09-26T22:49:11",
        "not_after": "2026-12-25T22:56:35",
        "serial_number": "01EEE6AABB521D5E14FC315FD9985690",
    }
    rows = [
        {**base, "id": 29581274041},
        {**base, "id": 29581277802},
        {**base, "id": 30000000000, "serial_number": "02", "common_name": "a.example.com"},
    ]
    entries = parse_crt_sh(rows, "example.com")
    assert [e.ct_entry_id for e in entries] == [30000000000, 29581274041]
    assert entries[1].serial_number == "01eee6aabb521d5e14fc315fd9985690"
    assert entries[1].sans == ("*.example.com", "example.com")
    assert entries[1].not_before == datetime(2026, 9, 26, 22, 49, 11, tzinfo=UTC)
