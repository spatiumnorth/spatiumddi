"""#5480 — the Web UI allow-list must not cut off agents and supervisors.

Remote agents and supervisors reach the control plane on 443, the port the
allow-list gates, so the rendered 80/443 accept carries their addresses too.
"""

from __future__ import annotations

import hashlib
import os
import uuid

from sqlalchemy.ext.asyncio import AsyncSession

from app.models.appliance import APPLIANCE_STATE_APPROVED, Appliance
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
    db.add(DHCPServer(name="k1", driver="kea", host="203.0.113.9", port=67))
    for name, kw in (
        ("a1", {"node_ips": ["192.0.2.11", "2001:db8::11"]}),
        ("a2", {"last_seen_ip": "192.0.2.12"}),
        ("a3", {"node_ip": "192.0.2.13", "last_seen_ip": "10.42.0.5"}),
    ):
        der = os.urandom(32)
        db.add(
            Appliance(
                id=uuid.uuid4(),
                hostname=name,
                public_key_der=der,
                public_key_fingerprint=hashlib.sha256(der).hexdigest(),
                state=APPLIANCE_STATE_APPROVED,
                deployment_kind="appliance",
                appliance_variant="application",
                **kw,
            )
        )
    await db.flush()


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
