"""The Web UI allow-list as the firewall renders it (#5480).

``platform_settings.web_ui_allowed_cidrs`` is what the operator types, and it
gates tcp 80/443 on every node. Remote DNS/DHCP agents and remote supervisors
reach the control plane on that very port (``https://<control plane>``), so
an allow-list of "the admin subnet" would drop every heartbeat and config
long-poll from anywhere else: the agents keep serving from cache and go stale.

Nothing in the list said they were welcome, so the renderer input is widened
here instead of making the operator enumerate machines the platform already
knows about: the operator's ranges plus a host CIDR (``/32`` v4, ``/128`` v6)
for every registered agent and appliance. An empty operator list stays empty
(open to all, sentinel kept) — widening it would turn "open" into "restricted
to the agents".

Only the RENDER input is widened; the stored value, the GET endpoint and the
lockout guard keep speaking about the operator's own list.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.appliance import Appliance
from app.models.dhcp import DHCPServer
from app.models.dns import DNSServer


def _host_cidr(raw: Any) -> str | None:
    try:
        addr = ipaddress.ip_address(str(raw).strip())
    except ValueError:
        return None
    return f"{addr}/{128 if addr.version == 6 else 32}"


def _collect(values: Iterable[Any]) -> set[str]:
    return {c for c in (_host_cidr(v) for v in values) if c}


async def effective_web_ui_cidrs(db: AsyncSession, operator_cidrs: list[str]) -> list[str]:
    """``operator_cidrs`` ∪ the host CIDR of every registered agent / appliance.

    Returns ``[]`` unchanged when the operator list is empty (Web UI open).
    """
    base = list(operator_cidrs or [])
    if not base:
        return []
    ips: set[str] = set()
    # An agent's ``host`` is an operator-set label that is often an IP; the
    # address it actually connected from is ``last_seen_ip``. Take both.
    for model in (DNSServer, DHCPServer):
        for row in (await db.execute(select(model.host, model.last_seen_ip))).all():
            ips |= _collect(row)
    # Prefer the node's routable InternalIP: ``last_seen_ip`` is the supervisor
    # pod's source address on an in-cluster heartbeat. Fall back to it only
    # for a row that has reported no node address yet.
    rows = await db.execute(
        select(Appliance.node_ip, Appliance.node_ips, Appliance.last_seen_ip).where(
            Appliance.revoked_at.is_(None)
        )
    )
    for node_ip, node_ips, last_seen_ip in rows.all():
        reported = _collect([*(node_ips or []), node_ip])
        ips |= reported or _collect([last_seen_ip])
    for cidr in sorted(ips, key=lambda c: (ipaddress.ip_network(c).version, c)):
        if cidr not in base:
            base.append(cidr)
    return base
