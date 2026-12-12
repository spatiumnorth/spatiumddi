"""#5480 — the Web UI allow-list must not cut off agents and supervisors.

Remote agents and supervisors reach the control plane on 443, the port the
allow-list gates, so the rendered 80/443 accept carries their addresses too.
"""

from __future__ import annotations

import hashlib
import os
import uuid

from sqlalchemy.ext.asyncio import AsyncSession

from app.models.appliance import (
    APPLIANCE_STATE_APPROVED,
    APPLIANCE_STATE_PENDING_APPROVAL,
    Appliance,
)
from app.models.dhcp import DHCPServer
from app.models.dns import DNSServer, DNSServerGroup
from app.services.appliance.web_ui_scope import effective_web_ui_cidrs


async def _seed(db: AsyncSession) -> None:
    group = DNSServerGroup(name=f"g-{uuid.uuid4().hex[:6]}")
    db.add(group)
    await db.flush()
    db.add(
        DNSServer(
            group_id=group.id,
            name="d1",
            driver="bind9",
            host="dns1.example.test",
            port=53,
            last_seen_ip="198.51.100.7",
        )
    )
    db.add(
        DHCPServer(
            name="k1",
            driver="kea",
            host="k1",
            port=67,
            agent_approved=True,
            last_seen_ip="203.0.113.9",
        )
    )
    for name, kw in (
        ("a1", {"node_ips": ["192.0.2.11", "2001:db8::11"]}),
        ("a2", {"last_seen_ip": "192.0.2.12"}),
        ("a3", {"node_ip": "192.0.2.13", "last_seen_ip": "10.42.0.5"}),
    ):
        _appliance(db, name, state=APPLIANCE_STATE_APPROVED, **kw)
    await db.flush()


def _appliance(db: AsyncSession, name: str, **kw: object) -> None:
    der = os.urandom(32)
    db.add(
        Appliance(
            id=uuid.uuid4(),
            hostname=name,
            public_key_der=der,
            public_key_fingerprint=hashlib.sha256(der).hexdigest(),
            deployment_kind="appliance",
            appliance_variant="application",
            **kw,
        )
    )


async def test_agents_and_appliances_join_the_allowlist(db_session: AsyncSession) -> None:
    await _seed(db_session)
    out = await effective_web_ui_cidrs(db_session, ["10.9.0.0/24"])
    assert out[0] == "10.9.0.0/24"
    for want in (
        "198.51.100.7/32",
        "203.0.113.9/32",
        "192.0.2.11/32",
        "2001:db8::11/128",
        "192.0.2.12/32",
        "192.0.2.13/32",
    ):
        assert want in out
    # A pod source address is not used when the node reported its own IP.
    assert "10.42.0.5/32" not in out
    # A hostname label is not an address.
    assert not any("dns1" in c for c in out)


async def test_empty_list_stays_open(db_session: AsyncSession) -> None:
    await _seed(db_session)
    assert await effective_web_ui_cidrs(db_session, []) == []


async def test_operator_ranges_not_duplicated(db_session: AsyncSession) -> None:
    await _seed(db_session)
    out = await effective_web_ui_cidrs(db_session, ["192.0.2.11/32"])
    assert out.count("192.0.2.11/32") == 1


async def test_render_inputs_carry_agents_only_when_scoped(db_session: AsyncSession) -> None:
    from app.api.v1.appliance.supervisor import firewall_render_inputs
    from app.models.settings import PlatformSettings

    await _seed(db_session)
    cfg = await db_session.get(PlatformSettings, 1) or PlatformSettings(id=1)
    db_session.add(cfg)
    cfg.web_ui_allowed_cidrs = ["10.9.0.0/24"]
    await db_session.flush()
    row = (await db_session.execute(Appliance.__table__.select().limit(1))).first()
    appliance = await db_session.get(Appliance, row.id)
    inputs = await firewall_render_inputs(db_session, appliance)
    assert "10.9.0.0/24" in inputs["web_ui_allowed_cidrs"]
    assert "198.51.100.7/32" in inputs["web_ui_allowed_cidrs"]

    cfg.web_ui_allowed_cidrs = []
    await db_session.flush()
    inputs = await firewall_render_inputs(db_session, appliance)
    assert inputs["web_ui_allowed_cidrs"] == []


async def test_unadmitted_rows_do_not_widen(db_session: AsyncSession) -> None:
    """A pending or revoked registration, an unapproved agent, and an
    agentless server's ``host`` (an address the control plane dials, never one
    that calls in) must not open 80/443."""
    from datetime import UTC, datetime

    group = DNSServerGroup(name=f"g-{uuid.uuid4().hex[:6]}")
    db_session.add(group)
    await db_session.flush()
    db_session.add(
        DNSServer(
            group_id=group.id,
            name="pending-dns",
            driver="bind9",
            host="pending-dns",
            port=53,
            pending_approval=True,
            last_seen_ip="198.51.100.21",
        )
    )
    db_session.add(
        DNSServer(
            group_id=group.id,
            name="win",
            driver="windows_dns",
            host="198.51.100.22",
            port=53,
        )
    )
    db_session.add(
        DHCPServer(
            name="unapproved",
            driver="kea",
            host="198.51.100.23",
            port=67,
            agent_approved=False,
            last_seen_ip="198.51.100.24",
        )
    )
    _appliance(
        db_session,
        "pending",
        state=APPLIANCE_STATE_PENDING_APPROVAL,
        last_seen_ip="198.51.100.25",
    )
    _appliance(
        db_session,
        "revoked",
        state=APPLIANCE_STATE_APPROVED,
        revoked_at=datetime.now(UTC),
        node_ip="198.51.100.26",
    )
    await db_session.flush()
    assert await effective_web_ui_cidrs(db_session, ["10.9.0.0/24"]) == ["10.9.0.0/24"]


async def test_covered_and_pod_addresses_add_nothing(db_session: AsyncSession) -> None:
    """An agent already inside the operator's ranges, or an in-cluster agent
    reporting its pod address, must not grow (and churn) the rendered list."""
    group = DNSServerGroup(name=f"g-{uuid.uuid4().hex[:6]}")
    db_session.add(group)
    await db_session.flush()
    for name, ip in (("inside", "10.9.0.40"), ("pod", "10.42.3.7"), ("svc", "10.43.0.9")):
        db_session.add(
            DNSServer(
                group_id=group.id, name=name, driver="bind9", host=name, port=53, last_seen_ip=ip
            )
        )
    _appliance(
        db_session,
        "cp",
        state=APPLIANCE_STATE_APPROVED,
        node_ip="10.9.0.5",
        pod_cidr="10.42.0.0/16,2001:db8:42::/56",
        service_cidr="10.43.0.0/16",
    )
    await db_session.flush()
    assert await effective_web_ui_cidrs(db_session, ["10.9.0.0/24"]) == ["10.9.0.0/24"]
