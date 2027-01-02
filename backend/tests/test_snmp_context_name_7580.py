"""#7580 — the SNMPv3 context name reaches pysnmp on every kind of read."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock

import pytest

from app.services.snmp import poller


def _hlapi(asked: list[Any]) -> MagicMock:
    """Stand-in for ``pysnmp.hlapi``: records the context of each request."""

    async def _walk(*args: Any, **_kw: Any):
        asked.append(args[3])
        return
        yield  # pragma: no cover — makes this an async generator

    async def _get(*args: Any, **_kw: Any):
        asked.append(args[3])
        return (None, 0, 0, [(None, "x"), (None, "1.3.6"), (None, "n"), (None, 100)])

    async def _create(*_a: Any, **_kw: Any):
        return object()

    hlapi = MagicMock()
    hlapi.ContextData = lambda **kw: kw.get("contextName", "")
    hlapi.bulk_walk_cmd = _walk
    hlapi.walk_cmd = _walk
    hlapi.get_cmd = _get
    hlapi.UdpTransportTarget.create = _create
    return hlapi


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("version", "name", "sent"),
    [("v3", "vrf-blue", "vrf-blue"), ("v3", "", ""), ("v3", None, ""), ("v2c", "vrf-blue", "")],
)
async def test_every_read_is_asked_in_the_context(
    monkeypatch: pytest.MonkeyPatch, version: str, name: str | None, sent: str
) -> None:
    asked: list[Any] = []
    hlapi = _hlapi(asked)
    monkeypatch.setattr(poller, "_import_hlapi", lambda: hlapi)
    monkeypatch.setattr(poller, "_build_auth", lambda device, h: None)
    device = SimpleNamespace(
        snmp_version=version,
        v3_context_name=name,
        ip_address="192.0.2.1",
        snmp_port=161,
        snmp_timeout_seconds=1,
        snmp_retries=0,
    )

    for read in (
        poller.test_connection,
        poller.walk_interfaces,
        poller.walk_arp,
        poller.walk_fdb,
        poller.walk_lldp_neighbours,
    ):
        before = len(asked)
        await read(device)
        assert len(asked) > before, read.__name__

    assert set(asked) == {sent}
