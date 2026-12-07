"""#5111 — an assigned DNS / DHCP role with an empty agent key is logged at start-up."""

from __future__ import annotations

import time
import uuid

import pytest
from sqlalchemy.ext.asyncio import AsyncSession
from structlog.testing import capture_logs

from app.config import settings
from app.models.appliance import APPLIANCE_STATE_APPROVED, Appliance
from app.services.appliance.agent_key_gap import log_agent_key_gaps


async def _appliance(db: AsyncSession, roles: list[str]) -> None:
    db.add(
        Appliance(
            id=uuid.uuid4(),
            hostname=f"ddi-{uuid.uuid4().hex[:8]}",
            state=APPLIANCE_STATE_APPROVED,
            public_key_der=b"fake-key",
            public_key_fingerprint="ff" * 32,
            cert_serial="0000",
            deployment_kind="appliance",
            session_token_hash="x",
            assigned_roles=roles,
        )
    )
    await db.commit()


@pytest.fixture
def _session(db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch) -> None:
    from tests.conftest import _TestSessionLocal

    monkeypatch.setattr("app.db.AsyncSessionLocal", _TestSessionLocal)


@pytest.mark.usefixtures("_session")
async def test_empty_keys_with_assigned_roles_are_logged(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    await _appliance(db_session, ["dns-bind9", "dhcp"])
    monkeypatch.setattr(settings, "dns_agent_key", "")
    monkeypatch.setattr(settings, "dhcp_agent_key", "")
    with capture_logs() as logs:
        gaps = await log_agent_key_gaps()
    assert gaps == ["DNS_AGENT_KEY", "DHCP_AGENT_KEY"]
    errs = [e for e in logs if e["event"] == "agent_key_missing_for_assigned_role"]
    assert {e["env"] for e in errs} == {"DNS_AGENT_KEY", "DHCP_AGENT_KEY"}
    assert all(e["log_level"] == "error" for e in errs)


@pytest.mark.usefixtures("_session")
async def test_set_key_or_unassigned_role_is_silent(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    await _appliance(db_session, ["dns-bind9"])
    monkeypatch.setattr(settings, "dns_agent_key", "k" * 48)
    monkeypatch.setattr(settings, "dhcp_agent_key", "")
    with capture_logs() as logs:
        gaps = await log_agent_key_gaps()
    assert gaps == []
    assert not [e for e in logs if e["event"] == "agent_key_missing_for_assigned_role"]


async def test_slow_or_failing_read_never_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    import asyncio

    from app.services.appliance import agent_key_gap

    class _Hang:
        async def __aenter__(self) -> _Hang:
            await asyncio.sleep(30)
            return self

        async def __aexit__(self, *a: object) -> None:
            return None

    monkeypatch.setattr("app.db.AsyncSessionLocal", lambda: _Hang())
    monkeypatch.setattr(agent_key_gap, "_TIMEOUT_SECONDS", 0.05)
    monkeypatch.setattr(settings, "dns_agent_key", "")
    started = time.monotonic()
    assert await agent_key_gap.log_agent_key_gaps() == []
    assert time.monotonic() - started < 5  # the 30 s hang was cut at the bound

    def _boom() -> None:
        raise RuntimeError("relation does not exist")

    monkeypatch.setattr("app.db.AsyncSessionLocal", _boom)
    assert await agent_key_gap.log_agent_key_gaps() == []
