"""A refused agent or supervisor credential writes a committed ``denied``
audit row, with repeats folded into one."""

from __future__ import annotations

import asyncio
import json
import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core import denial_audit
from app.models.audit import AuditLog
from app.models.dns import DNSServer, DNSServerGroup
from app.services.dns.agent_token import mint_agent_token

_SECRET = "probe-presented-secret-0123456789"


@pytest.fixture(autouse=True)
def _fresh_window(monkeypatch: pytest.MonkeyPatch) -> None:
    getattr(denial_audit, "reset_agent_refusals", lambda: None)()
    monkeypatch.setenv("DNS_AGENT_KEY", "right-dns-key")
    monkeypatch.setenv("DHCP_AGENT_KEY", "right-dhcp-key")
    monkeypatch.setenv("LG_AGENT_KEY", "right-lg-key")


async def _rows(db: AsyncSession) -> list[AuditLog]:
    # A rollback first: only a row the handler COMMITTED is still there.
    await db.rollback()
    res = await db.execute(
        select(AuditLog).where(AuditLog.action.like("%.agent.auth_refused")).order_by(AuditLog.seq)
    )
    return list(res.scalars().all())


def _dump(row: AuditLog) -> str:
    return json.dumps({c.name: str(getattr(row, c.name)) for c in AuditLog.__table__.columns})


@pytest.mark.parametrize(
    ("kind", "base", "header"),
    [
        ("dns", "/api/v1/dns/agents", "X-DNS-Agent-Key"),
        ("dhcp", "/api/v1/dhcp/agents", "X-DHCP-Agent-Key"),
        ("looking_glass", "/api/v1/looking-glass/agents", "X-LG-Agent-Key"),
    ],
)
@pytest.mark.asyncio
async def test_refused_key_and_token_are_recorded_once(
    client: AsyncClient, db_session: AsyncSession, kind: str, base: str, header: str
) -> None:
    for _ in range(3):
        key = await client.post(f"{base}/register", headers={header: _SECRET}, json={})
        assert key.status_code == 401
        assert key.json()["detail"] == "Invalid bootstrap key"
        bad = await client.post(
            f"{base}/heartbeat", headers={"Authorization": f"Bearer {_SECRET}"}, json={}
        )
        assert bad.status_code == 401
        assert bad.json()["detail"].startswith("Invalid token: ")

    rows = await _rows(db_session)

    assert [r.new_value["reason"] for r in rows] == ["bad_bootstrap_key", "invalid_token"]
    for row in rows:
        assert row.action == f"{kind}.agent.auth_refused"
        assert row.result == "denied"
        assert row.source_ip
        assert _SECRET not in _dump(row)


@pytest.mark.asyncio
async def test_stale_token_and_gone_server_name_the_server(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    group = DNSServerGroup(name=f"g-{uuid.uuid4().hex[:8]}")
    db_session.add(group)
    await db_session.flush()
    server = DNSServer(group_id=group.id, name="ns1", driver="bind9", host="10.0.0.1")
    server.agent_jwt_hash = "not-the-presented-one"
    db_session.add(server)
    await db_session.commit()
    server_id = str(server.id)

    stale, _ = mint_agent_token(server_id, str(uuid.uuid4()), "fp")
    gone_id = str(uuid.uuid4())
    gone, _ = mint_agent_token(gone_id, str(uuid.uuid4()), "fp")
    for token, status, detail in (
        (stale, 401, "Stale token"),
        (gone, 404, "Server not found"),
    ):
        response = await client.post(
            "/api/v1/dns/agents/heartbeat",
            headers={"Authorization": f"Bearer {token}"},
            json={},
        )
        assert (response.status_code, response.json()["detail"]) == (status, detail)

    rows = await _rows(db_session)

    assert [(r.new_value["reason"], r.resource_id) for r in rows] == [
        ("stale_token", server_id),
        ("server_gone", gone_id),
    ]
    assert stale not in _dump(rows[0])
    assert gone not in _dump(rows[1])


@pytest.mark.asyncio
async def test_missing_token_is_recorded(client: AsyncClient, db_session: AsyncSession) -> None:
    response = await client.get("/api/v1/dns/agents/config")
    assert response.status_code == 401

    rows = await _rows(db_session)

    assert [r.new_value["reason"] for r in rows] == ["missing_token"]


@pytest.mark.asyncio
async def test_refused_supervisor_session_is_recorded(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.api.v1.appliance import supervisor  # noqa: PLC0415

    monkeypatch.setattr(supervisor, "_CONSUME_FAILURE_DELAY_S", 0)
    claimed = str(uuid.uuid4())
    for path in ("/api/v1/appliance/supervisor/poll", "/api/v1/appliance/supervisor/heartbeat"):
        response = await client.post(path, json={"appliance_id": claimed, "session_token": _SECRET})
        assert response.status_code == 403, response.text
        assert response.json()["detail"] == "Invalid appliance or session."

    rows = await _rows(db_session)

    # one reason from one address: folded, whichever endpoint was asked
    assert [(r.action, r.resource_id) for r in rows] == [("supervisor.agent.auth_refused", claimed)]
    assert _SECRET not in _dump(rows[0])


@pytest.mark.asyncio
async def test_the_next_window_counts_what_was_folded(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    clock = [10_000.0]
    monkeypatch.setattr(denial_audit, "monotonic", lambda: clock[0])
    for _ in range(4):
        await client.get("/api/v1/dns/agents/config")
    clock[0] += denial_audit.AGENT_REFUSAL_WINDOW_S + 1
    await client.get("/api/v1/dns/agents/config")

    rows = await _rows(db_session)

    assert len(rows) == 2
    assert "earlier_refusals_not_recorded" not in rows[0].new_value
    assert rows[1].new_value["earlier_refusals_not_recorded"] == 3


def test_rows_per_window_are_capped_across_callers(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(denial_audit, "AGENT_REFUSAL_MAX_ROWS", 5)
    claimed = [
        denial_audit._claim_refusal_row(("dns", f"192.0.2.{i}", "invalid_token", None))
        for i in range(50)
    ]
    assert claimed.count(0) == 5
    assert len(denial_audit._refusals.seen) == 5


@pytest.mark.asyncio
async def test_a_write_that_hangs_does_not_hold_the_answer(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A database that does not answer, or a held audit-chain lock: the agent
    still gets its answer, and one write at a time waits for the database."""
    running: list[int] = [0, 0]  # now, most at once
    release = asyncio.Event()

    async def _hang(*_args: object) -> None:
        running[0] += 1
        running[1] = max(running)
        await release.wait()
        running[0] -= 1

    monkeypatch.setattr(denial_audit, "_write", _hang)
    monkeypatch.setattr(denial_audit, "AGENT_REFUSAL_WRITE_WAIT_S", 0.05, raising=False)

    async with asyncio.timeout(5):
        missing = await client.get("/api/v1/dns/agents/config")
        bad = await client.get(
            "/api/v1/dns/agents/config", headers={"Authorization": f"Bearer {_SECRET}"}
        )

    assert (missing.status_code, bad.status_code) == (401, 401)
    assert running[1] == 1
    release.set()
    await asyncio.gather(*getattr(denial_audit, "_pending_writes", ()))


def test_refusals_over_the_cap_are_counted_for_a_known_caller(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clock = [10_000.0]
    monkeypatch.setattr(denial_audit, "monotonic", lambda: clock[0])
    monkeypatch.setattr(denial_audit, "AGENT_REFUSAL_MAX_ROWS", 1)
    known = ("dns", "192.0.2.1", "invalid_token", None)
    other = ("dns", "192.0.2.2", "invalid_token", None)
    assert denial_audit._claim_refusal_row(known) == 0

    clock[0] += denial_audit.AGENT_REFUSAL_WINDOW_S + 1
    assert denial_audit._claim_refusal_row(other) == 0
    assert denial_audit._claim_refusal_row(known) is None
    assert denial_audit._claim_refusal_row(known) is None

    clock[0] += denial_audit.AGENT_REFUSAL_WINDOW_S
    assert denial_audit._claim_refusal_row(known) == 2


@pytest.mark.asyncio
async def test_refused_self_bootstrap_token_is_recorded(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.api.v1.appliance import supervisor  # noqa: PLC0415

    monkeypatch.setattr(supervisor, "_CONSUME_FAILURE_DELAY_S", 0)
    monkeypatch.setattr(supervisor, "_self_bootstrap_token_matches", lambda _token: False)

    response = await client.post(
        "/api/v1/appliance/self-register-bootstrap",
        json={
            "appliance_variant": "full-stack",
            "bootstrap_token": _SECRET,
            "hostname": "node1",
            "public_key_der_b64": "AAAA",
        },
    )

    assert response.status_code == 403, response.text
    assert response.json()["detail"] == "Self-bootstrap unavailable on this host"
    rows = await _rows(db_session)
    assert [r.new_value["reason"] for r in rows] == ["bad_bootstrap_token"]
    assert _SECRET not in _dump(rows[0])
