"""Which DNS / DHCP agents run another release than the control plane (#5941).

The verdict is ``app.core.versions.version_skew``; the server lists, the
copilot tools and the ``agent_version_skew`` rule all read it. The control
plane's version is set per test.
"""

from __future__ import annotations

import importlib.util
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import func, select, text, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.core.security import create_access_token, hash_password
from app.core.versions import version_skew
from app.models.alerts import AlertEvent, AlertRule
from app.models.auth import User
from app.models.dhcp import DHCPServer, DHCPServerGroup
from app.models.dns import DNSServer, DNSServerGroup
from app.services import alerts, feature_modules
from app.services.ai.tools.dhcp import ListDHCPServersArgs, list_dhcp_servers
from app.services.ai.tools.dns import FindDnsServersArgs, find_dns_servers
from tests.conftest import _TestSessionLocal

_MIGRATION = (
    Path(__file__).resolve().parents[1]
    / "alembic"
    / "versions"
    / "c5a1e9d4f730_agent_version_skew.py"
)


@pytest.fixture(autouse=True)
def _control_plane_runs_1_2_0(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "version", "1.2.0")


@pytest.mark.parametrize(
    ("agent", "control", "verdict"),
    [
        ("1.2.0", "1.2.0", "same"),
        ("1.1.9", "1.2.0", "behind"),
        ("1.2.0-rc.1", "1.2.0", "behind"),
        ("1.0.10", "1.0.9", "ahead"),
        ("2026.09.04-1", "1.0.0", "behind"),
        ("dev", "1.2.0", "unknown"),
        ("0.0.0-nightly-20261220+abc1234", "1.2.0", "unknown"),
        (None, "1.2.0", "unknown"),
        ("", "1.2.0", "unknown"),
        ("1.2.0", "dev", "unknown"),
        ("dev", "dev", "unknown"),
    ],
)
def test_version_skew(agent: str | None, control: str, verdict: str) -> None:
    assert version_skew(agent, control) == verdict


async def _headers(db: AsyncSession, *, superadmin: bool = True) -> dict[str, str]:
    user = User(
        username=f"u{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.test",
        display_name="u",
        hashed_password=hash_password("Passw0rd!Passw0rd!"),
        is_superadmin=superadmin,
    )
    db.add(user)
    await db.commit()
    return {"Authorization": f"Bearer {create_access_token(str(user.id))}"}


async def _fleet(db: AsyncSession) -> tuple[DNSServerGroup, DHCPServerGroup]:
    """One agent of every verdict in each of a DNS and a DHCP group."""
    dns = DNSServerGroup(name="skew-dns")
    dhcp = DHCPServerGroup(name="skew-dhcp")
    db.add_all([dns, dhcp])
    await db.flush()
    for name, version in (
        ("same", "1.2.0"),
        ("behind", "1.1.0"),
        ("ahead", "1.3.0"),
        ("unknown", "dev"),
    ):
        db.add(
            DNSServer(group_id=dns.id, name=name, host=name, driver="bind9", agent_version=version)
        )
        db.add(
            DHCPServer(
                server_group_id=dhcp.id,
                name=name,
                host=name,
                driver="kea",
                agent_version=version,
            )
        )
    db.add(DNSServer(group_id=dns.id, name="na", host="na", driver="technitium_api"))
    db.add(DHCPServer(server_group_id=dhcp.id, name="na", host="na", driver="windows_dhcp"))
    await db.commit()
    return dns, dhcp


_EXPECTED = {
    "same": "same",
    "behind": "behind",
    "ahead": "ahead",
    "unknown": "unknown",
    "na": "not_applicable",
}


async def test_server_lists_carry_the_verdict_and_filter_on_it(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    dns, _dhcp = await _fleet(db_session)
    headers = await _headers(db_session)
    for url in (f"/api/v1/dns/groups/{dns.id}/servers", "/api/v1/dhcp/servers"):
        r = await client.get(url, headers=headers)
        assert r.status_code == 200, r.text
        assert {s["name"]: s["version_skew"] for s in r.json()} == _EXPECTED

        r = await client.get(
            url, headers=headers, params=[("version_skew", "behind"), ("version_skew", "ahead")]
        )
        assert sorted(s["name"] for s in r.json()) == ["ahead", "behind"]
        r = await client.get(url, headers=headers, params={"version_skew": "not_applicable"})
        assert [s["name"] for s in r.json()] == ["na"]

        for bad in ("", "old", "x" * 500, "1"):
            r = await client.get(url, headers=headers, params={"version_skew": bad})
            assert r.status_code == 422, (bad, r.text)


async def test_the_lists_still_need_permission(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    dns, _dhcp = await _fleet(db_session)
    headers = await _headers(db_session, superadmin=False)
    for url in (f"/api/v1/dns/groups/{dns.id}/servers", "/api/v1/dhcp/servers"):
        assert (await client.get(url, params={"version_skew": "behind"})).status_code == 401
        r = await client.get(url, headers=headers, params={"version_skew": "behind"})
        assert r.status_code == 403, r.text


async def test_copilot_tools_carry_the_verdict_and_filter_before_the_limit(
    db_session: AsyncSession,
) -> None:
    await _fleet(db_session)
    user = User(username="t", is_superadmin=True)

    rows = await find_dns_servers(db_session, user, FindDnsServersArgs())
    assert {r["name"]: r["version_skew"] for r in rows} == _EXPECTED
    # "behind" sorts after "ahead": a limit applied first would lose it.
    rows = await find_dns_servers(
        db_session, user, FindDnsServersArgs(version_skew=["behind"], limit=1)
    )
    assert [r["name"] for r in rows] == ["behind"]

    rows = await list_dhcp_servers(db_session, user, ListDHCPServersArgs())
    assert {r["name"]: r["version_skew"] for r in rows} == _EXPECTED
    assert {r["name"]: r["agent_version"] for r in rows}["behind"] == "1.1.0"
    rows = await list_dhcp_servers(
        db_session, user, ListDHCPServersArgs(version_skew=["behind", "ahead"])
    )
    assert [r["name"] for r in rows] == ["ahead", "behind"]

    with pytest.raises(ValueError):
        FindDnsServersArgs(version_skew=["old"])
    with pytest.raises(ValueError):
        ListDHCPServersArgs(version_skew="behind")


async def _rule(db: AsyncSession, **kw: Any) -> AlertRule:
    values: dict[str, Any] = {
        "name": "skew",
        "rule_type": alerts.RULE_TYPE_AGENT_VERSION_SKEW,
        "severity": "warning",
        "enabled": True,
        "threshold_days": 2,
    }
    values.update(kw)
    rule = AlertRule(**values)
    db.add(rule)
    await db.commit()
    return rule


async def _open(db: AsyncSession) -> list[str]:
    rows = await db.execute(
        select(AlertEvent.subject_display).where(AlertEvent.resolved_at.is_(None))
    )
    return sorted(rows.scalars().all())


async def _age_stamps(db: AsyncSession, days: int) -> None:
    for model in (DNSServer, DHCPServer):
        await db.execute(
            update(model)
            .where(model.version_skew_since.is_not(None))
            .values(version_skew_since=datetime.now(UTC) - timedelta(days=days))
        )
    await db.commit()


async def _stamped(db: AsyncSession) -> list[str]:
    names: list[str] = []
    for model in (DNSServer, DHCPServer):
        rows = await db.execute(select(model.name).where(model.version_skew_since.is_not(None)))
        names += rows.scalars().all()
    return sorted(names)


async def test_the_rule_fires_after_the_set_time_and_resolves(db_session: AsyncSession) -> None:
    await _fleet(db_session)
    await _rule(db_session)
    before = await db_session.scalar(
        select(DNSServer.modified_at).where(DNSServer.name == "behind")
    )

    await alerts.evaluate_all(db_session)
    assert await _stamped(db_session) == ["ahead", "ahead", "behind", "behind"]
    assert await _open(db_session) == []  # the set time has not passed
    after = await db_session.scalar(select(DNSServer.modified_at).where(DNSServer.name == "behind"))
    assert after == before

    await _age_stamps(db_session, 3)
    await alerts.evaluate_all(db_session)
    assert await _open(db_session) == [
        "ahead (DHCP)",
        "ahead (DNS)",
        "behind (DHCP)",
        "behind (DNS)",
    ]

    # The DNS agent catches up, and the DHCP one is paused for work on it.
    await db_session.execute(
        update(DNSServer).where(DNSServer.name == "behind").values(agent_version="1.2.0")
    )
    await db_session.execute(
        update(DHCPServer).where(DHCPServer.name == "behind").values(maintenance_mode=True)
    )
    await db_session.commit()
    await alerts.evaluate_all(db_session)
    assert await _open(db_session) == ["ahead (DHCP)", "ahead (DNS)"]
    assert await _stamped(db_session) == ["ahead", "ahead", "behind"]


async def test_a_disabled_rule_fires_nothing_but_the_clock_runs(
    db_session: AsyncSession,
) -> None:
    await _fleet(db_session)
    await _rule(db_session, enabled=False)
    await alerts.evaluate_all(db_session)
    await _age_stamps(db_session, 30)
    await alerts.evaluate_all(db_session)
    assert await _open(db_session) == []
    assert await _stamped(db_session) == ["ahead", "ahead", "behind", "behind"]


async def test_a_control_plane_that_is_not_a_release_marks_nothing(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    await _fleet(db_session)
    await alerts.evaluate_all(db_session)
    monkeypatch.setattr(settings, "version", "dev")
    await alerts.evaluate_all(db_session)
    assert await _stamped(db_session) == []


async def test_migration_seeds_one_disabled_rule(db_session: AsyncSession) -> None:
    spec = importlib.util.spec_from_file_location("_mig_c5a1e9d4f730", _MIGRATION)
    assert spec is not None and spec.loader is not None
    mig = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mig)

    for _ in range(2):
        await db_session.execute(mig.SEED_RULE_SQL, mig.seed_params())
        await db_session.commit()

    count = await db_session.scalar(
        select(func.count())
        .select_from(AlertRule)
        .where(AlertRule.rule_type == alerts.RULE_TYPE_AGENT_VERSION_SKEW)
    )
    assert count == 1
    rule = await db_session.scalar(select(AlertRule))
    assert rule is not None
    assert not rule.enabled
    assert rule.threshold_days == 1
    assert rule.rule_type in alerts.RULE_TYPES


async def test_the_clock_does_not_hold_a_server_row_locked_through_the_pass(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An agent's heartbeat updates its server row. The stamp is committed
    before the rules run, so it does not wait for the whole pass. That commit
    comes before the evaluator lock is taken: it would release the lock, and a
    second pass could then open and send every alert twice."""
    dns, _ = await _fleet(db_session)
    real = feature_modules.get_enabled_modules
    locked: list[int] = []
    second_pass_gets_in: list[bool] = []

    async def _during_the_pass(db: AsyncSession) -> Any:
        async with _TestSessionLocal() as other:
            rows = await other.execute(
                select(DNSServer.id)
                .where(DNSServer.group_id == dns.id)
                .with_for_update(nowait=True)
            )
            locked.append(len(rows.all()))
            got = await other.execute(
                text("SELECT pg_try_advisory_xact_lock(:k)"),
                {"k": alerts._EVALUATE_LOCK_KEY},  # noqa: SLF001
            )
            second_pass_gets_in.append(bool(got.scalar()))
            await other.rollback()
        return await real(db)

    monkeypatch.setattr(feature_modules, "get_enabled_modules", _during_the_pass)

    await alerts.evaluate_all(db_session)

    assert locked == [5]
    assert second_pass_gets_in == [False]
