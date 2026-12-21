"""Shared pytest fixtures for the DNS agent tests."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest

from spatium_dns_agent.config import AgentConfig


@pytest.fixture
def agent_cfg(tmp_path: Path) -> AgentConfig:
    return AgentConfig(
        control_plane_url="http://localhost:8000",
        dns_agent_key="test-key",
        server_name="dns-test",
        driver="bind9",
        roles=["authoritative"],
        group_name="default",
        tls_ca_path=None,
        insecure_skip_tls_verify=True,
        state_dir=tmp_path,
    )


@pytest.fixture(autouse=True)
def _reset_reauth_state() -> Iterator[None]:
    """#2052 — re-registration pacing is process-wide; tests start clean."""
    from spatium_dns_agent import bootstrap

    bootstrap._reset_reauth_state()
    yield
    bootstrap._reset_reauth_state()


@pytest.fixture(autouse=True)
def _short_ready_wait(monkeypatch: pytest.MonkeyPatch) -> None:
    """#5596 — a test that applies through a real BIND9 driver has no named to
    answer the health zone; do not make it wait out the production bound."""
    from spatium_dns_agent import sync

    monkeypatch.setattr(sync, "READY_WAIT_SECONDS", 0.2)
