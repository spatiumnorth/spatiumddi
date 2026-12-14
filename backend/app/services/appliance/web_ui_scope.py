"""The Web UI allow-list as the firewall renders it (#5480).

``platform_settings.web_ui_allowed_cidrs`` is what the operator types, and it
gates tcp 80/443 on every node. Remote DNS/DHCP agents and remote supervisors
reach the control plane on that very port (``https://<control plane>``), so
an allow-list of "the admin subnet" would drop every heartbeat and config
long-poll from anywhere else: the agents keep serving from cache and go stale.

Nothing in the list said they were welcome, so the renderer input is widened
here instead of making the operator enumerate machines the platform already
knows about: the operator's ranges plus a host CIDR (``/32`` v4, ``/128`` v6)
for every agent and appliance the operator has admitted. An empty operator list stays empty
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

from app.models.appliance import APPLIANCE_STATE_APPROVED, Appliance
from app.models.dhcp import DHCPServer
from app.models.dns import DNSServer

_Net = ipaddress.IPv4Network | ipaddress.IPv6Network


def _host_cidr(raw: Any) -> str | None:
    try:
        addr = ipaddress.ip_address(str(raw).strip())
    except ValueError:
        return None
    return f"{addr}/{128 if addr.version == 6 else 32}"


def _collect(values: Iterable[Any]) -> set[str]:
    return {c for c in (_host_cidr(v) for v in values) if c}


def _nets(values: Iterable[Any]) -> list[_Net]:
    out: list[_Net] = []
    for raw in values:
        for part in str(raw or "").split(","):
            try:
                out.append(ipaddress.ip_network(part.strip(), strict=False))
            except ValueError:
                continue
    return out


def _covered(cidr: str, nets: list[_Net]) -> bool:
    host = ipaddress.ip_network(cidr)
    return any(host.version == n.version and host.subnet_of(n) for n in nets)  # type: ignore[arg-type]


async def effective_web_ui_cidrs(db: AsyncSession, operator_cidrs: list[str]) -> list[str]:
    """``operator_cidrs`` ∪ the host CIDR of every admitted agent / appliance.

    Returns ``[]`` unchanged when the operator list is empty (Web UI open).

    Only rows the operator has let in count: an appliance must be
    ``approved`` and not revoked, a DNS agent not ``pending_approval``, a
    DHCP agent ``agent_approved``. A pending registration must not be able to
    widen the firewall by registering.

    For DNS/DHCP only ``last_seen_ip`` is used: the address the agent's
    authenticated heartbeat actually came from. ``host`` is not: for an
    agentless server (Windows, cloud) it is an address the control plane
    dials, never one that calls in, and an agent's PSK lets it pick its own
    ``hostname``, which becomes ``host`` on a DHCP auto-register.

    An address already inside the operator's ranges, or inside a cluster's
    pod/service network (an in-cluster agent's ``last_seen_ip`` is its pod
    address, which changes on every restart), adds nothing and is skipped,
    so it does not churn the render (and the VIP's loadBalancerSourceRanges,
    which is a helm revision per change).
    """
    base = list(operator_cidrs or [])
    if not base:
        return []
    ips: set[str] = set()
    dns_rows = await db.execute(
        select(DNSServer.last_seen_ip).where(DNSServer.pending_approval.is_(False))
    )
    dhcp_rows = await db.execute(
        select(DHCPServer.last_seen_ip).where(DHCPServer.agent_approved.is_(True))
    )
    ips |= _collect(r[0] for r in dns_rows.all())
    ips |= _collect(r[0] for r in dhcp_rows.all())
    # Prefer the node's routable InternalIP: ``last_seen_ip`` is the supervisor
    # pod's source address on an in-cluster heartbeat. Fall back to it only
    # for a row that has reported no node address yet.
    rows = await db.execute(
        select(
            Appliance.node_ip,
            Appliance.node_ips,
            Appliance.last_seen_ip,
            Appliance.pod_cidr,
            Appliance.service_cidr,
        ).where(
            Appliance.revoked_at.is_(None),
            Appliance.state == APPLIANCE_STATE_APPROVED,
        )
    )
    skip = _nets(base)
    for node_ip, node_ips, last_seen_ip, pod_cidr, service_cidr in rows.all():
        reported = _collect([*(node_ips or []), node_ip])
        ips |= reported or _collect([last_seen_ip])
        skip += _nets([pod_cidr, service_cidr])
    for cidr in sorted(ips, key=lambda c: (ipaddress.ip_network(c).version, c)):
        if cidr not in base and not _covered(cidr, skip):
            base.append(cidr)
    return base
