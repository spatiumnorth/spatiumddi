"""A domain no registry has answered for is not "unsigned" (#6255).

``dnssec_signed`` is NULL until a lookup answers. The API and the Copilot
report ``dnssec_status: unknown``, the DNSSEC alert rule records nothing, and
rows stored as ``false`` by an earlier release are put back to NULL by the
migration and after a restore.
"""

from __future__ import annotations

import importlib.util
import uuid
from pathlib import Path
from typing import Any

import pytest
from alembic.migration import MigrationContext
from alembic.operations import Operations
from httpx import AsyncClient
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.alerts import AlertEvent, AlertRule
from app.models.audit import AuditLog
from app.models.auth import User
from app.models.domain import Domain
from app.services import domain_refresh
from app.services.ai.tools.network_modeling import ListDomainsArgs, list_domains
from app.services.alerts import evaluate_all

_RULE = "domain_dnssec_status_changed"


def _registry(monkeypatch: pytest.MonkeyPatch, *, signed: bool | None) -> None:
    """Stub RDAP: ``signed`` is the answer, None is a lookup that fails."""

    async def _state(_name: str) -> str:
        return "available"

    async def _lookup(_name: str) -> dict[str, Any] | None:
        if signed is None:
            return None
        return {
            "registrar": "Example Registrar",
            "registrant_org": None,
            "registered_at": None,
            "expires_at": None,
            "last_renewed_at": None,
            "nameservers": [],
            "dnssec_signed": signed,
            "raw": {"ldhName": "acme-6255.com"},
        }

    monkeypatch.setattr(domain_refresh, "rdap_service_state", _state)
    monkeypatch.setattr(domain_refresh, "lookup_domain", _lookup)


async def _user(db: AsyncSession) -> tuple[User, dict[str, str]]:
    user = User(
        username=f"u-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.com",
        display_name="Admin",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    db.add(user)
    await db.commit()
    return user, {"Authorization": f"Bearer {create_access_token(str(user.id))}"}


async def _rule(db: AsyncSession) -> AlertRule:
    rule = AlertRule(name="dnssec", rule_type=_RULE, severity="warning", enabled=True)
    db.add(rule)
    await db.commit()
    return rule


async def _events(db: AsyncSession, rule: AlertRule) -> list[tuple[str, str, bool]]:
    rows = (
        (
            await db.execute(
                select(AlertEvent)
                .where(AlertEvent.rule_id == rule.id)
                .order_by(AlertEvent.fired_at)
            )
        )
        .scalars()
        .all()
    )
    return [(e.severity, e.message, e.resolved_at is None) for e in rows]


def _opened(events: list[tuple[str, str, bool]]) -> list[str]:
    return [message for _, message, is_open in events if is_open]


async def _add(client: AsyncClient, h: dict[str, str], name: str) -> dict[str, Any]:
    r = await client.post("/api/v1/domains", json={"name": name}, headers=h)
    assert r.status_code == 201, r.text
    return r.json()


async def _refresh(client: AsyncClient, h: dict[str, str], domain_id: str) -> dict[str, Any]:
    r = await client.post(f"/api/v1/domains/{domain_id}/refresh-whois", headers=h)
    assert r.status_code == 200, r.text
    return r.json()


async def _column(db: AsyncSession, name: str) -> bool | None:
    return (
        await db.execute(text("SELECT dnssec_signed FROM domain WHERE name = :n"), {"n": name})
    ).scalar_one()


@pytest.mark.asyncio
async def test_new_domain_reads_unknown(client: AsyncClient, db_session: AsyncSession) -> None:
    user, h = await _user(db_session)
    body = await _add(client, h, "acme-6255.com")

    assert body["dnssec_status"] == "unknown"
    assert body["dnssec_signed"] is False
    assert await _column(db_session, "acme-6255.com") is None
    listed = (await client.get("/api/v1/domains", headers=h)).json()["items"]
    assert [i["dnssec_status"] for i in listed] == ["unknown"]
    [tool] = await list_domains(db_session, user, ListDomainsArgs())
    assert tool["dnssec_signed"] is None
    assert tool["dnssec_status"] == "unknown"


@pytest.mark.asyncio
async def test_first_answer_is_a_baseline_and_a_later_change_fires_once(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, h = await _user(db_session)
    rule = await _rule(db_session)
    domain_id = (await _add(client, h, "acme-6255.com"))["id"]

    _registry(monkeypatch, signed=None)
    body = await _refresh(client, h, domain_id)
    assert (body["whois_state"], body["dnssec_status"]) == ("unreachable", "unknown")
    await evaluate_all(db_session)
    assert await _events(db_session, rule) == []

    _registry(monkeypatch, signed=True)
    assert (await _refresh(client, h, domain_id))["dnssec_status"] == "signed"
    await evaluate_all(db_session)
    assert _opened(await _events(db_session, rule)) == []

    # A failed lookup keeps the answer, and is not a change.
    _registry(monkeypatch, signed=None)
    assert (await _refresh(client, h, domain_id))["dnssec_status"] == "signed"
    await evaluate_all(db_session)
    assert _opened(await _events(db_session, rule)) == []

    _registry(monkeypatch, signed=False)
    assert (await _refresh(client, h, domain_id))["dnssec_status"] == "unsigned"
    await evaluate_all(db_session)
    await evaluate_all(db_session)
    assert _opened(await _events(db_session, rule)) == [
        "Domain acme-6255.com DNSSEC status changed: True → False"
    ]


@pytest.mark.asyncio
async def test_history_does_not_claim_a_value_before_the_first_answer(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, h = await _user(db_session)
    domain_id = (await _add(client, h, "acme-6255.com"))["id"]
    _registry(monkeypatch, signed=True)
    await _refresh(client, h, domain_id)

    entry = (
        await db_session.execute(select(AuditLog).where(AuditLog.action == "refresh_whois"))
    ).scalar_one()
    assert entry.new_value["dnssec_signed_before"] is None
    assert entry.new_value["dnssec_signed"] is True


def _migration() -> Any:
    [path] = (Path(__file__).parents[1] / "alembic" / "versions").glob("*_domain_dnssec_unknown.py")
    spec = importlib.util.spec_from_file_location("m6255", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


async def _migrate(db: AsyncSession, step: str) -> None:
    module = _migration()

    def _run(conn: Any) -> None:
        with Operations.context(MigrationContext.configure(conn)):
            getattr(module, step)()

    await (await db.connection()).run_sync(_run)
    await db.commit()


def _baseline(rule: AlertRule, d: Domain, value: bool) -> AlertEvent:
    """The silent first observation as an earlier release recorded it."""
    return AlertEvent(
        rule_id=rule.id,
        subject_type="domain",
        subject_id=str(d.id),
        subject_display=d.name,
        severity="info",
        message=f"Initial DNSSEC status baseline for {d.name}: {value}",
        fired_at=d.created_at,
        resolved_at=d.created_at,
        last_observed_value={"from": None, "to": value},
    )


@pytest.mark.asyncio
async def test_upgrade_clears_only_what_was_never_answered(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, h = await _user(db_session)
    rule = await _rule(db_session)
    await _migrate(db_session, "downgrade")
    try:
        # What 1.1.1 stored: false with no answer, false and true with one.
        never = Domain(name="never-6255.com", dnssec_signed=False)
        unsigned = Domain(name="unsigned-6255.com", dnssec_signed=False, whois_data={"a": 1})
        signed = Domain(name="signed-6255.com", dnssec_signed=True, whois_data={"a": 1})
        db_session.add_all([never, unsigned, signed])
        await db_session.commit()
        for d in (never, unsigned, signed):
            await db_session.refresh(d)
        db_session.add_all(
            [
                _baseline(rule, never, False),
                _baseline(rule, unsigned, False),
                _baseline(rule, signed, True),
            ]
        )
        await db_session.commit()
        never_id = str(never.id)
    finally:
        await _migrate(db_session, "upgrade")

    assert await _column(db_session, "never-6255.com") is None
    assert await _column(db_session, "unsigned-6255.com") is False
    assert await _column(db_session, "signed-6255.com") is True
    assert sorted(m.split()[5] for _, m, _ in await _events(db_session, rule)) == [
        "signed-6255.com:",
        "unsigned-6255.com:",
    ]

    _registry(monkeypatch, signed=True)
    await _refresh(client, h, never_id)
    await evaluate_all(db_session)
    assert _opened(await _events(db_session, rule)) == []

    _registry(monkeypatch, signed=False)
    await _refresh(client, h, never_id)
    await evaluate_all(db_session)
    await evaluate_all(db_session)
    assert _opened(await _events(db_session, rule)) == [
        "Domain never-6255.com DNSSEC status changed: True → False"
    ]
