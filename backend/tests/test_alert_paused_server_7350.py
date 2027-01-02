"""A paused server is no subject of "Server unreachable" (#7350).

The health checks leave a paused server as it is, so one that was already gone
kept its status, and its alert stayed open for the length of the pause.
"""

from __future__ import annotations

from sqlalchemy.ext.asyncio import AsyncSession

from app.models.alerts import AlertRule
from app.models.dhcp import DHCPServer, DHCPServerGroup
from app.models.dns import DNSServer, DNSServerGroup
from app.services.alerts import _matching_server_subjects


async def test_pause_takes_a_gone_server_out_and_resume_brings_it_back(
    db_session: AsyncSession,
) -> None:
    dns_group = DNSServerGroup(name="g-dns")
    dhcp_group = DHCPServerGroup(name="g-dhcp")
    db_session.add_all([dns_group, dhcp_group])
    await db_session.flush()
    dns = DNSServer(
        name="ns1", driver="bind9", host="192.0.2.1", group_id=dns_group.id, status="unreachable"
    )
    dhcp = DHCPServer(
        name="kea1",
        driver="kea",
        host="192.0.2.2",
        port=67,
        server_group_id=dhcp_group.id,
        status="unreachable",
    )
    db_session.add_all([dns, dhcp])
    await db_session.flush()
    rule = AlertRule(name="r", rule_type="server_unreachable", server_type="any", severity="info")

    async def subjects() -> set[str]:
        return {m[0] for m in await _matching_server_subjects(db_session, rule)}

    both = {f"dns:{dns.id}", f"dhcp:{dhcp.id}"}
    assert await subjects() == both
    dns.maintenance_mode = dhcp.maintenance_mode = True
    await db_session.flush()
    assert await subjects() == set()
    dns.maintenance_mode = dhcp.maintenance_mode = False
    await db_session.flush()
    assert await subjects() == both
