"""A Kea server that is gone no longer counts DISCOVERs (#7343).

Its last heartbeat said "running", and that word stood for good, so the flood
rule's row did not say that nothing is watching.
"""

from __future__ import annotations

from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dhcp import DHCPServer
from app.services.dhcp.discover_rates import watch_status


def _kea(name: str, status: str, watch: str) -> DHCPServer:
    return DHCPServer(
        name=name,
        driver="kea",
        host="192.0.2.10",
        port=67,
        status=status,
        discover_watch_state=watch,
    )


async def test_the_only_watching_server_is_gone(db_session: AsyncSession) -> None:
    db_session.add(_kea("kea-1", "unreachable", "running"))
    await db_session.flush()
    got = await watch_status(db_session)
    assert got["running_servers"] == []
    assert got["warning"] is not None
    assert "nothing is heard from: kea-1" in got["warning"]


async def test_a_second_server_that_is_there_keeps_it_quiet(db_session: AsyncSession) -> None:
    db_session.add_all(
        [_kea("kea-1", "unreachable", "running"), _kea("kea-2", "active", "running")]
    )
    await db_session.flush()
    got = await watch_status(db_session)
    assert got["running_servers"] == ["kea-2"]
    assert got["warning"] is None
