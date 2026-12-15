"""Scheduled delegation health checks (#4736).

The verdict (``compare``) is pure and tested on its own; ``check_zone`` is
driven with a fake query function so no packet leaves the test; the REST
routes, the alert matcher, the Copilot tool and the sweep gate are exercised
against the database.
"""

from __future__ import annotations

import contextlib
import uuid
from typing import Any

import dns.flags
import dns.message
import dns.rcode
import dns.rrset
import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.main import _BUILTIN_ROLES
from app.models.alerts import AlertRule
from app.models.audit import AuditLog
from app.models.auth import Group, Role, User
from app.models.dns import DNSDelegationCheck, DNSRecord, DNSServerGroup, DNSZone
from app.models.settings import PlatformSettings
from app.services import alerts as alerts_svc
from app.services.dns import delegation_health as dh

# ── pure verdict ──────────────────────────────────────────────────────────


def _parent(ns: set[str], glue: dict[str, set[str]] | None = None, ds: set[str] | None = None):
    return dh.ParentView(source="group", parent_name="example.test.", ns=ns, glue=glue or {}, ds=ds)


def _codes(findings: list[dh.Finding]) -> list[str]:
    return sorted(f.code for f in findings)


def test_matching_delegation_has_no_findings() -> None:
    ns = {"ns1.dev.example.test", "ns2.other.net"}
    parent = _parent(ns, {"ns1.dev.example.test": {"10.1.1.1"}})
    child = dh.ChildView(ns=set(ns), addrs={"ns1.dev.example.test": {"10.1.1.1"}})
    assert dh.compare("dev.example.test.", parent, child, {"ns1.dev.example.test": None}) == []


def test_ns_mismatch_names_both_sides() -> None:
    parent = _parent({"ns1.other.net", "old.other.net"})
    child = dh.ChildView(ns={"ns1.other.net", "new.other.net"})
    out = dh.compare("dev.example.test.", parent, child)
    assert _codes(out) == ["ns_mismatch"]
    assert out[0].severity == "error"
    assert "old.other.net" in out[0].message and "new.other.net" in out[0].message


def test_extra_ns_only_in_the_zone_is_a_warning() -> None:
    parent = _parent({"a.other.net", "b.other.net"})
    child = dh.ChildView(ns={"a.other.net", "b.other.net", "c.other.net"})
    out = dh.compare("dev.example.test.", parent, child)
    assert [(f.code, f.severity) for f in out] == [("ns_mismatch", "warning")]


def test_single_ns_is_a_warning() -> None:
    out = dh.compare(
        "dev.example.test.", _parent({"a.other.net"}), dh.ChildView(ns={"a.other.net"})
    )
    assert [(f.code, f.severity) for f in out] == [("single_ns", "warning")]


def test_glue_missing_and_mismatch_only_for_in_zone_names() -> None:
    ns = {"ns1.dev.example.test", "ns2.dev.example.test", "ns3.elsewhere.net"}
    parent = _parent(ns, {"ns2.dev.example.test": {"10.0.0.9"}})
    child = dh.ChildView(
        ns=set(ns),
        addrs={"ns1.dev.example.test": {"10.1.1.1"}, "ns2.dev.example.test": {"10.1.1.2"}},
    )
    out = dh.compare("dev.example.test.", parent, child)
    assert _codes(out) == ["glue_mismatch", "glue_missing"]
    by = {f.code: f for f in out}
    assert by["glue_missing"].subject == "ns1.dev.example.test"
    assert "10.0.0.9" in by["glue_mismatch"].message and "10.1.1.2" in by["glue_mismatch"].message


def test_lame_nameserver_is_an_error() -> None:
    parent = _parent({"a.other.net", "b.other.net"})
    child = dh.ChildView(ns={"a.other.net", "b.other.net"})
    out = dh.compare("dev.example.test.", parent, child, {"a.other.net": None, "b.other.net": "x"})
    assert [(f.code, f.subject) for f in out] == [("lame", "b.other.net")]


def test_no_ns_at_the_parent_is_no_delegation() -> None:
    out = dh.compare("dev.example.test.", _parent(set()), dh.ChildView(ns={"a.other.net"}))
    assert _codes(out) == ["no_delegation"]


def test_ds_judgement() -> None:
    key = "1234 13 2 abcd"
    signed = dh.ChildView(ns={"a.o.net", "b.o.net"}, ds={key}, signed=True)
    ns = {"a.o.net", "b.o.net"}
    assert dh.compare("z.test.", _parent(ns, ds={key}), signed) == []
    assert _codes(dh.compare("z.test.", _parent(ns, ds={"9 13 2 ff"}), signed)) == ["ds_mismatch"]
    assert _codes(dh.compare("z.test.", _parent(ns, ds=set()), signed)) == ["ds_missing"]
    unsigned = dh.ChildView(ns=ns)
    assert _codes(dh.compare("z.test.", _parent(ns, ds={key}), unsigned)) == ["ds_stale"]
    # DS RRset unreadable: never judged.
    assert dh.compare("z.test.", _parent(ns, ds=None), signed) == []


def test_norm_ds_reads_rdata_and_presentation_lines() -> None:
    want = "1234 13 2 abcdef01"
    assert dh.norm_ds("1234 13 2 ABCDEF01") == want
    assert dh.norm_ds("z.test. 3600 IN DS 1234 13 2 ABCD EF01") == want
    assert dh.norm_ds("garbage") is None


# ── check_zone against the group ──────────────────────────────────────────


def _soa_reply(zone: str, *, aa: bool = True, rcode: int = 0) -> Any:
    q = dns.message.make_query(zone, "SOA")
    r = dns.message.make_response(q)
    if aa:
        r.flags |= dns.flags.AA
    if rcode:
        r.set_rcode(rcode)
    else:
        r.answer.append(dns.rrset.from_text(zone, 300, "IN", "SOA", "ns1.x. h.x. 1 2 3 4 5"))
    return r


class FakeNet:
    """Answers SOA per address: ``behaviour[addr]`` is "ok", "timeout", "refused" or "notaa"."""

    def __init__(self, behaviour: dict[str, str]) -> None:
        self.behaviour = behaviour
        self.calls: list[tuple[str, str, str]] = []

    async def __call__(self, addr: str, qname: str, rdtype: str, rd: bool) -> Any:
        self.calls.append((addr, qname, rdtype))
        how = self.behaviour.get(addr, "timeout")
        if how == "timeout":
            raise TimeoutError
        if how == "refused":
            return _soa_reply(qname, aa=False, rcode=dns.rcode.REFUSED)
        return _soa_reply(qname, aa=how == "ok")


async def _group(db: AsyncSession) -> DNSServerGroup:
    g = DNSServerGroup(name=f"g4736-{uuid.uuid4().hex[:6]}")
    db.add(g)
    await db.flush()
    return g


def _zone(group: DNSServerGroup, name: str, **kw: Any) -> DNSZone:
    return DNSZone(
        group_id=group.id,
        name=name,
        zone_type=kw.pop("zone_type", "primary"),
        kind="forward",
        primary_ns="ns1.example.test.",
        admin_email="a.example.test.",
        **kw,
    )


def _rec(zone: DNSZone, name: str, rtype: str, value: str) -> DNSRecord:
    return DNSRecord(
        zone_id=zone.id,
        name=name,
        fqdn=f"{name}.{zone.name}" if name != "@" else zone.name,
        record_type=rtype,
        value=value,
        ttl=300,
    )


async def _delegated(
    db: AsyncSession,
    *,
    parent_ns: list[str],
    parent_glue: dict[str, str],
    child_ns: list[str],
    child_addrs: dict[str, str],
) -> tuple[DNSZone, DNSZone]:
    g = await _group(db)
    parent = _zone(g, "example.test.")
    child = _zone(g, "dev.example.test.")
    db.add_all([parent, child])
    await db.flush()
    for h in parent_ns:
        db.add(_rec(parent, "dev", "NS", h))
    for rel, ip in parent_glue.items():
        db.add(_rec(parent, rel, "A", ip))
    for h in child_ns:
        db.add(_rec(child, "@", "NS", h))
    for rel, ip in child_addrs.items():
        db.add(_rec(child, rel, "A", ip))
    await db.flush()
    return parent, child


@pytest.mark.asyncio
async def test_a_correct_delegation_is_healthy(db_session: AsyncSession) -> None:
    _p, child = await _delegated(
        db_session,
        parent_ns=["ns1.dev.example.test.", "ns2.dev.example.test."],
        parent_glue={"ns1.dev": "10.1.1.1", "ns2.dev": "10.1.1.2"},
        child_ns=["ns1.dev.example.test.", "ns2.dev.example.test."],
        child_addrs={"ns1": "10.1.1.1", "ns2": "10.1.1.2"},
    )
    net = FakeNet({"10.1.1.1": "ok", "10.1.1.2": "ok"})
    res = await dh.check_zone(db_session, child, public_lookup=False, query=net)
    assert res.status == dh.HEALTHY, res.findings
    assert res.source == "group" and res.parent_ns == res.child_ns
    assert {a for a, _q, _t in net.calls} == {"10.1.1.1", "10.1.1.2"}


@pytest.mark.asyncio
@pytest.mark.parametrize("how", ["timeout", "refused", "notaa"])
async def test_a_lame_parent_nameserver_is_unhealthy(db_session: AsyncSession, how: str) -> None:
    _p, child = await _delegated(
        db_session,
        parent_ns=["ns1.dev.example.test.", "ns2.dev.example.test."],
        parent_glue={"ns1.dev": "10.1.1.1", "ns2.dev": "10.1.1.2"},
        child_ns=["ns1.dev.example.test.", "ns2.dev.example.test."],
        child_addrs={"ns1": "10.1.1.1", "ns2": "10.1.1.2"},
    )
    res = await dh.check_zone(
        db_session, child, public_lookup=False, query=FakeNet({"10.1.1.1": "ok", "10.1.1.2": how})
    )
    assert res.status == dh.UNHEALTHY
    lame = [f for f in res.findings if f.code == dh.LAME]
    assert [f.subject for f in lame] == ["ns2.dev.example.test"]


@pytest.mark.asyncio
async def test_stale_glue_and_retired_ns_are_found(db_session: AsyncSession) -> None:
    _p, child = await _delegated(
        db_session,
        parent_ns=["ns1.dev.example.test.", "old.dev.example.test."],
        parent_glue={"ns1.dev": "10.9.9.9"},
        child_ns=["ns1.dev.example.test."],
        child_addrs={"ns1": "10.1.1.1"},
    )
    res = await dh.check_zone(db_session, child, public_lookup=False, query=FakeNet({}))
    assert res.status == dh.UNHEALTHY
    codes = {f.code for f in res.findings}
    assert {dh.NS_MISMATCH, dh.GLUE_MISMATCH, dh.GLUE_MISSING} <= codes


@pytest.mark.asyncio
async def test_a_zone_without_a_delegation_in_its_group_is_skipped(
    db_session: AsyncSession,
) -> None:
    g = await _group(db_session)
    parent, child = _zone(g, "example.test."), _zone(g, "dev.example.test.")
    db_session.add_all([parent, child])
    await db_session.flush()
    net = FakeNet({})
    res = await dh.check_zone(db_session, child, public_lookup=False, query=net)
    assert res.status == dh.SKIPPED and not net.calls


@pytest.mark.asyncio
async def test_secondary_and_private_zones_are_skipped_without_traffic(
    db_session: AsyncSession,
) -> None:
    g = await _group(db_session)
    sec = _zone(g, "acme-widgets.com.", zone_type="secondary")
    priv = _zone(g, "lab.corp.")
    rev = _zone(g, "1.168.192.in-addr.arpa.")
    db_session.add_all([sec, priv, rev])
    await db_session.flush()
    net = FakeNet({})
    for z in (sec, priv, rev):
        res = await dh.check_zone(db_session, z, public_lookup=True, query=net)
        assert res.status == dh.SKIPPED, z.name
    assert not net.calls


@pytest.mark.asyncio
async def test_a_public_zone_sends_nothing_unless_the_lookup_is_on(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    g = await _group(db_session)
    z = _zone(g, "acme-widgets.com.")
    db_session.add(z)
    await db_session.flush()

    def _boom() -> Any:
        raise AssertionError("a resolver was built with the public lookup off")

    monkeypatch.setattr(dh, "_resolver", _boom)
    net = FakeNet({})
    res = await dh.check_zone(db_session, z, public_lookup=False, query=net)
    assert res.status == dh.SKIPPED and "off" in res.summary and not net.calls


class _FakeResolver:
    def __init__(self, table: dict[tuple[str, str], list[str]]) -> None:
        self.table = table
        self.asked: list[tuple[str, str]] = []

    async def resolve(self, name: str, rdtype: str) -> list[str]:
        self.asked.append((name, rdtype))
        hit = self.table.get((name.lower(), rdtype))
        if hit is None:
            raise LookupError(name)
        return hit


def _referral(zone: str, ns: list[str], glue: dict[str, str]) -> Any:
    q = dns.message.make_query(zone, "NS")
    r = dns.message.make_response(q)
    r.authority.append(dns.rrset.from_text(zone, 300, "IN", "NS", *ns))
    for host, ip in glue.items():
        r.additional.append(dns.rrset.from_text(host, 300, "IN", "A", ip))
    return r


@pytest.mark.asyncio
async def test_public_zone_is_read_from_the_parents_nameservers(
    db_session: AsyncSession,
) -> None:
    g = await _group(db_session)
    z = _zone(g, "acme-widgets.com.", dnssec_enabled=False)
    db_session.add(z)
    await db_session.flush()
    db_session.add(_rec(z, "@", "NS", "ns1.acme-widgets.com."))
    db_session.add(_rec(z, "ns1", "A", "192.0.2.10"))
    await db_session.flush()

    resolver = _FakeResolver(
        {
            ("com.", "NS"): ["a.gtld.test."],
            ("a.gtld.test.", "A"): ["192.0.2.53"],
        }
    )
    seen: list[tuple[str, str, str, bool]] = []

    async def query(addr: str, qname: str, rdtype: str, rd: bool) -> Any:
        seen.append((addr, qname, rdtype, rd))
        if addr == "192.0.2.53":
            if rdtype == "NS":
                # the parent still lists the retired server and stale glue
                return _referral(
                    qname,
                    ["ns1.acme-widgets.com.", "old.acme-widgets.com."],
                    {"ns1.acme-widgets.com.": "192.0.2.99"},
                )
            return dns.message.make_response(dns.message.make_query(qname, rdtype))
        return _soa_reply(qname, aa=addr == "192.0.2.10")

    res = await dh.check_zone(db_session, z, public_lookup=True, query=query, resolver=resolver)
    assert res.source == "public" and res.parent_name == "com."
    assert res.status == dh.UNHEALTHY
    codes = {f.code for f in res.findings}
    assert {dh.NS_MISMATCH, dh.GLUE_MISMATCH, dh.GLUE_MISSING} <= codes
    # the delegation is read from the parent, with recursion off
    assert any(a == "192.0.2.53" and t == "NS" and rd is False for a, _q, t, rd in seen)


@pytest.mark.asyncio
async def test_public_zone_with_unreachable_parent_is_an_error_not_healthy(
    db_session: AsyncSession,
) -> None:
    g = await _group(db_session)
    z = _zone(g, "acme-widgets.com.")
    db_session.add(z)
    await db_session.flush()
    res = await dh.check_zone(
        db_session, z, public_lookup=True, query=FakeNet({}), resolver=_FakeResolver({})
    )
    assert res.status == dh.ERROR


@pytest.mark.asyncio
async def test_store_result_keeps_one_row_per_zone(db_session: AsyncSession) -> None:
    g = await _group(db_session)
    z = _zone(g, "lab.corp.")
    db_session.add(z)
    await db_session.flush()
    await dh.store_result(db_session, z, dh.CheckResult(dh.SKIPPED, "first"))
    await dh.store_result(db_session, z, dh.CheckResult(dh.HEALTHY, "second"))
    await db_session.commit()
    rows = (await db_session.execute(select(DNSDelegationCheck))).scalars().all()
    assert [(r.status, r.summary) for r in rows] == [("healthy", "second")]


# ── sweep + task gate ─────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_sweep_checks_every_primary_zone_and_survives_a_failure(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    g = await _group(db_session)
    a, b, sec = _zone(g, "a.corp."), _zone(g, "b.corp."), _zone(g, "c.corp.", zone_type="secondary")
    db_session.add_all([a, b, sec])
    await db_session.commit()

    real = dh.check_zone

    async def flaky(db: AsyncSession, zone: DNSZone, **kw: Any) -> dh.CheckResult:
        if zone.name == "a.corp.":
            raise RuntimeError("boom")
        return await real(db, zone, **kw)

    monkeypatch.setattr(dh, "check_zone", flaky)
    counts = await dh.sweep(db_session, public_lookup=False)
    assert counts["checked"] == 2 and counts["error"] == 1 and counts["skipped"] == 1
    got = {
        z.name: c.status
        for c, z in (
            await db_session.execute(
                select(DNSDelegationCheck, DNSZone).join(
                    DNSZone, DNSZone.id == DNSDelegationCheck.zone_id
                )
            )
        ).all()
    }
    assert got == {"a.corp.": "error", "b.corp.": "skipped"}


async def _run_task(db: AsyncSession, monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    from app.tasks import dns_delegation_check as task

    @contextlib.asynccontextmanager
    async def _session():
        yield db

    monkeypatch.setattr(task, "task_session", _session)
    return await task._sweep_async()  # noqa: SLF001


@pytest.mark.asyncio
async def test_the_scheduled_sweep_is_off_by_default_and_sends_nothing(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    ps = await db_session.get(PlatformSettings, 1)
    if ps is None:
        ps = PlatformSettings(id=1)
        db_session.add(ps)
        await db_session.flush()
    assert ps.dns_delegation_check_enabled is False
    assert ps.dns_delegation_public_lookup_enabled is False
    g = await _group(db_session)
    db_session.add(_zone(g, "acme-widgets.com."))
    await db_session.commit()

    async def _no(*a: Any, **k: Any) -> Any:
        raise AssertionError("queried while the check is off")

    monkeypatch.setattr(dh, "dns_query", _no)
    assert (await _run_task(db_session, monkeypatch)) == {"status": "disabled"}
    assert (await db_session.execute(select(DNSDelegationCheck))).first() is None

    ps.dns_delegation_check_enabled = True  # public lookup still off
    await db_session.commit()
    out = await _run_task(db_session, monkeypatch)
    assert out["status"] == "ok" and out["skipped"] == 1


# ── REST ──────────────────────────────────────────────────────────────────


async def _user(
    db: AsyncSession, *, role: str | None = None, permissions: list[dict[str, Any]] | None = None
) -> dict[str, str]:
    tag = uuid.uuid4().hex[:8]
    user = User(
        username=f"u4736-{tag}",
        email=f"{tag}@example.test",
        display_name="u",
        hashed_password=hash_password("x"),
        is_superadmin=role is None and permissions is None,
    )
    if role is not None or permissions is not None:
        perms = list(_BUILTIN_ROLES[role][1]) if role is not None else list(permissions or [])
        r = Role(name=f"r-{tag}", description="", permissions=perms)
        grp = Group(name=f"g-{tag}", description="")
        grp.roles = [r]
        grp.users = [user]
        db.add_all([r, grp])
    db.add(user)
    await db.flush()
    return {"Authorization": f"Bearer {create_access_token(str(user.id))}"}


@pytest.mark.asyncio
async def test_rest_read_check_and_list(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    g = await _group(db_session)
    zones = [_zone(g, f"z{i}.corp.") for i in range(3)]
    db_session.add_all(zones)
    await db_session.flush()
    for z, status in zip(zones, ("healthy", "unhealthy", "warning"), strict=True):
        db_session.add(
            DNSDelegationCheck(
                zone_id=z.id,
                status=status,
                summary=status,
                findings=[{"code": "lame", "severity": "error", "subject": "x", "message": "m"}],
            )
        )
    await db_session.commit()
    admin = await _user(db_session)
    viewer = await _user(db_session, role="Viewer")
    nobody = await _user(db_session, permissions=[{"action": "read", "resource_type": "subnet"}])

    one = f"/api/v1/dns/groups/{g.id}/zones/{zones[1].id}/delegation-health"
    for url in (one, "/api/v1/dns/delegation-health"):
        assert (await client.get(url, headers=nobody)).status_code == 403
        assert (await client.get(url)).status_code in (401, 403)

    r = await client.get(one, headers=viewer)
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "unhealthy" and r.json()["findings"][0]["code"] == "lame"

    # worst first, paginated, filterable
    r = await client.get("/api/v1/dns/delegation-health?page_size=2", headers=viewer)
    body = r.json()
    assert body["total"] == 3 and [i["status"] for i in body["items"]] == ["unhealthy", "warning"]
    r = await client.get("/api/v1/dns/delegation-health?page=2&page_size=2", headers=viewer)
    assert [i["status"] for i in r.json()["items"]] == ["healthy"]
    r = await client.get("/api/v1/dns/delegation-health?status=warning", headers=viewer)
    assert r.json()["total"] == 1
    assert (
        await client.get("/api/v1/dns/delegation-health?page_size=0", headers=viewer)
    ).status_code == 422

    # a trashed zone drops out of the list
    zones[0].deleted_at = __import__("datetime").datetime.now(__import__("datetime").UTC)
    await db_session.commit()
    r = await client.get("/api/v1/dns/delegation-health", headers=viewer)
    assert r.json()["total"] == 2

    # never checked
    fresh = _zone(g, "fresh.corp.")
    db_session.add(fresh)
    await db_session.commit()
    r = await client.get(
        f"/api/v1/dns/groups/{g.id}/zones/{fresh.id}/delegation-health", headers=viewer
    )
    assert r.json()["status"] == "never_checked" and r.json()["checked_at"] is None
    assert (
        await client.get(
            f"/api/v1/dns/groups/{g.id}/zones/{uuid.uuid4()}/delegation-health", headers=admin
        )
    ).status_code == 404

    # a viewer cannot run a check; an admin can, and it is audited
    chk = f"/api/v1/dns/groups/{g.id}/zones/{fresh.id}/delegation-health/check"
    assert (await client.post(chk, headers=viewer)).status_code == 403

    async def _no(*a: Any, **k: Any) -> Any:
        raise AssertionError("queried")

    monkeypatch.setattr(dh, "dns_query", _no)
    r = await client.post(chk, headers=admin)
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "skipped"
    audit = (
        (await db_session.execute(select(AuditLog).where(AuditLog.action == "delegation_check")))
        .scalars()
        .all()
    )
    assert [a.resource_display for a in audit] == ["fresh.corp."]


@pytest.mark.asyncio
async def test_manual_check_of_a_public_zone_honours_the_public_switch(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    g = await _group(db_session)
    z = _zone(g, "acme-widgets.com.")
    db_session.add(z)
    await db_session.commit()
    admin = await _user(db_session)

    def _boom() -> Any:
        raise AssertionError("resolver built with the public lookup off")

    monkeypatch.setattr(dh, "_resolver", _boom)
    r = await client.post(
        f"/api/v1/dns/groups/{g.id}/zones/{z.id}/delegation-health/check", headers=admin
    )
    assert r.status_code == 200 and r.json()["status"] == "skipped"


# ── alert rule + Copilot tool ─────────────────────────────────────────────


@pytest.mark.asyncio
async def test_alert_matcher_fires_on_problems_only(db_session: AsyncSession) -> None:
    g = await _group(db_session)
    zs = {
        s: _zone(g, f"{s}.corp.") for s in ("healthy", "warning", "unhealthy", "skipped", "error")
    }
    db_session.add_all(zs.values())
    await db_session.flush()
    for s, z in zs.items():
        db_session.add(
            DNSDelegationCheck(
                zone_id=z.id,
                status=s,
                summary=s,
                findings=[
                    {"code": "lame", "severity": "error", "subject": "ns", "message": f"bad {s}"}
                ],
            )
        )
    rule = AlertRule(
        name="r", rule_type=alerts_svc.RULE_TYPE_DNS_DELEGATION_UNHEALTHY, severity="warning"
    )
    db_session.add(rule)
    await db_session.commit()
    got = await alerts_svc._matching_dns_delegation_unhealthy_subjects(db_session, rule)
    assert {m[1]: m[3] for m in got} == {"warning.corp.": "warning", "unhealthy.corp.": "critical"}
    assert alerts_svc.RULE_TYPE_DNS_DELEGATION_UNHEALTHY in alerts_svc.RULE_TYPES


@pytest.mark.asyncio
async def test_seed_rule_is_disabled_and_idempotent(db_session: AsyncSession) -> None:
    await alerts_svc.seed_dns_delegation_alert_rule()
    await alerts_svc.seed_dns_delegation_alert_rule()
    rules = (
        (
            await db_session.execute(
                select(AlertRule).where(
                    AlertRule.rule_type == alerts_svc.RULE_TYPE_DNS_DELEGATION_UNHEALTHY
                )
            )
        )
        .scalars()
        .all()
    )
    assert len(rules) == 1 and rules[0].enabled is False


@pytest.mark.asyncio
async def test_copilot_tool_reads_the_stored_result(db_session: AsyncSession) -> None:
    from app.services.ai.tools.dns import FindDnsDelegationHealthArgs, find_dns_delegation_health

    g = await _group(db_session)
    z = _zone(g, "lab.corp.")
    db_session.add(z)
    await db_session.flush()
    db_session.add(DNSDelegationCheck(zone_id=z.id, status="unhealthy", summary="s", findings=[]))
    await db_session.commit()
    user = (await db_session.execute(select(User))).scalars().first()
    if user is None:
        user = User(
            username="u4736-tool",
            email="t@example.test",
            display_name="t",
            hashed_password=hash_password("x"),
            is_superadmin=True,
        )
        db_session.add(user)
        await db_session.flush()
    out = await find_dns_delegation_health(db_session, user, FindDnsDelegationHealthArgs())
    assert [(r["zone_name"], r["status"]) for r in out] == [("lab.corp.", "unhealthy")]
    none = await find_dns_delegation_health(
        db_session, user, FindDnsDelegationHealthArgs(status="healthy")
    )
    assert none == []


# ── validator additions ───────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_parent_nxdomain_is_no_delegation_not_an_error() -> None:
    # An authoritative parent that says the name does not exist is the answer.
    async def query(addr: str, qname: str, rdtype: str, rd: bool) -> Any:
        r = dns.message.make_response(dns.message.make_query(qname, rdtype))
        r.flags |= dns.flags.AA
        r.set_rcode(dns.rcode.NXDOMAIN)
        return r

    resolver = _FakeResolver(
        {("com.", "NS"): ["a.gtld.test."], ("a.gtld.test.", "A"): ["192.0.2.53"]}
    )
    view, why = await dh.fetch_public_parent("gone.com.", query, resolver)
    assert why is None and view is not None and view.ns == set()
    assert [f.code for f in dh.compare("gone.com.", view, dh.ChildView(ns={"ns1.gone.com"}))] == [
        dh.NO_DELEGATION
    ]

    # A SERVFAIL / REFUSED server is still "did not answer".
    async def refused(addr: str, qname: str, rdtype: str, rd: bool) -> Any:
        r = dns.message.make_response(dns.message.make_query(qname, rdtype))
        r.set_rcode(dns.rcode.REFUSED)
        return r

    view, why = await dh.fetch_public_parent("gone.com.", refused, resolver)
    assert view is None and why


@pytest.mark.asyncio
async def test_ipv6_glue_is_compared_by_address_not_spelling(db_session: AsyncSession) -> None:
    g = await _group(db_session)
    parent = _zone(g, "example.test.")
    child = _zone(g, "dev.example.test.")
    db_session.add_all([parent, child])
    await db_session.flush()
    db_session.add(_rec(parent, "dev", "NS", "ns1.dev.example.test."))
    db_session.add(_rec(parent, "ns1.dev", "AAAA", "2001:0DB8:0:0:0:0:0:1"))
    db_session.add(_rec(child, "@", "NS", "NS1.dev.example.test."))
    db_session.add(_rec(child, "ns1", "AAAA", "2001:db8::1"))
    await db_session.flush()
    res = await dh.check_zone(
        db_session, child, public_lookup=False, query=FakeNet({"2001:db8::1": "ok"})
    )
    assert [f.code for f in res.findings if f.severity != "info"] == [dh.SINGLE_NS]


@pytest.mark.asyncio
async def test_blackholed_nameservers_are_probed_together(db_session: AsyncSession) -> None:
    # Six nameservers that never answer must cost one timeout, not six, so
    # the zone deadline is never what ends the check.
    import asyncio
    import time

    ns = [f"ns{i}.dev.example.test." for i in range(6)]
    _p, child = await _delegated(
        db_session,
        parent_ns=ns,
        parent_glue={f"ns{i}.dev": f"10.9.9.{i + 1}" for i in range(6)},
        child_ns=ns,
        child_addrs={f"ns{i}": f"10.9.9.{i + 1}" for i in range(6)},
    )

    async def slow(addr: str, qname: str, rdtype: str, rd: bool) -> Any:
        await asyncio.sleep(0.5)
        raise TimeoutError

    t = time.monotonic()
    res = await dh.check_zone(db_session, child, public_lookup=False, query=slow)
    assert time.monotonic() - t < 1.5
    assert res.status == dh.UNHEALTHY
    assert sum(1 for f in res.findings if f.code == dh.LAME) == 6


@pytest.mark.asyncio
async def test_zone_bound_token_sees_only_its_zone(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    from app.core.security import generate_api_token
    from app.models.auth import APIToken
    from app.services.ai.tools.dns import FindDnsDelegationHealthArgs, find_dns_delegation_health

    g = await _group(db_session)
    mine, other = _zone(g, "mine.corp."), _zone(g, "other.corp.")
    db_session.add_all([mine, other])
    await db_session.flush()
    for z in (mine, other):
        db_session.add(
            DNSDelegationCheck(zone_id=z.id, status="unhealthy", summary="s", findings=[])
        )
    owner = User(
        username=f"tok-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.test",
        display_name="t",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    db_session.add(owner)
    await db_session.flush()
    raw, _prefix, token_hash = generate_api_token()
    db_session.add(
        APIToken(
            name="t4736",
            token_hash=token_hash,
            prefix=raw[:10],
            scope="user",
            scopes=[],
            resource_grants=[
                {"action": "read", "resource_type": "dns_zone", "resource_id": str(mine.id)}
            ],
            user_id=owner.id,
            created_by_user_id=owner.id,
            is_active=True,
        )
    )
    await db_session.commit()
    h = {"Authorization": f"Bearer {raw}"}

    r = await client.get("/api/v1/dns/delegation-health", headers=h)
    assert r.status_code == 200, r.text
    assert [i["zone_name"] for i in r.json()["items"]] == ["mine.corp."]
    assert r.json()["total"] == 1
    base = f"/api/v1/dns/groups/{g.id}/zones"
    assert (await client.get(f"{base}/{mine.id}/delegation-health", headers=h)).status_code == 200
    assert (await client.get(f"{base}/{other.id}/delegation-health", headers=h)).status_code == 403
    # a read-only token cannot trigger a check, on either zone
    for z in (mine, other):
        r = await client.post(f"{base}/{z.id}/delegation-health/check", headers=h)
        assert r.status_code == 403, r.text

    # the Copilot tool narrows the same way
    owner._api_token_resource_grants = [
        {"action": "read", "resource_type": "dns_zone", "resource_id": str(mine.id)}
    ]
    out = await find_dns_delegation_health(db_session, owner, FindDnsDelegationHealthArgs())
    assert [r["zone_name"] for r in out] == ["mine.corp."]
