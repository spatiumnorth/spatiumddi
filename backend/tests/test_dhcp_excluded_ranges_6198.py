"""#6198 — excluded / reserved ranges inside a dynamic pool are not served.

A Windows scope with an exclusion is stored as a dynamic pool plus an
``excluded`` pool inside it. Kea was given the whole dynamic pool and leased
the excluded addresses.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.dhcp_pool_segments import subtract_ranges
from app.drivers.dhcp.base import ConfigBundle, PoolDef, ScopeDef, ServerOptionsDef
from app.drivers.dhcp.kea import KeaDriver
from app.models.dhcp import DHCPPool, DHCPScope, DHCPServer
from app.models.ipam import Subnet
from app.services.dhcp import agent_bundle
from app.services.dhcp.config_bundle import build_config_bundle
from app.services.dhcp.pool_occupancy import compute_pool_occupancy_batch
from app.services.dhcp.pool_ranges import subnet_served_ranges
from tests.test_dhcp_reservation_identifier_6199 import _import_from_windows


@pytest.mark.parametrize(
    ("withheld", "left"),
    [
        ([], [(10, 20)]),
        ([(13, 14)], [(10, 12), (15, 20)]),
        ([(1, 10), (20, 30)], [(11, 19)]),
        ([(15, 15), (12, 13), (13, 16)], [(10, 11), (17, 20)]),
        ([(1, 30)], []),
        ([(30, 40), (1, 5)], [(10, 20)]),
    ],
)
def test_subtract_ranges(withheld: list, left: list) -> None:
    assert subtract_ranges(10, 20, withheld) == left


def _render(*pools: PoolDef, cidr: str = "10.250.5.0/24") -> dict[str, Any]:
    family = "ipv6" if ":" in cidr else "ipv4"
    bundle = ConfigBundle(
        server_id="s",
        server_name="s",
        driver="kea",
        roles=(),
        options=ServerOptionsDef(options={}, lease_time=3600),
        scopes=(ScopeDef(subnet_cidr=cidr, lease_time=3600, pools=pools, address_family=family),),
        client_classes=(),
        generated_at=datetime.now(UTC),
    )
    doc = json.loads(KeaDriver().render_config(bundle))
    return doc["Dhcp6"]["subnet6"][0] if family == "ipv6" else doc["Dhcp4"]["subnet4"][0]


def test_the_control_plane_render_cuts_exclusions_out() -> None:
    subnet = _render(
        PoolDef("10.250.5.110", "10.250.5.190", class_restriction="phones"),
        PoolDef("10.250.5.130", "10.250.5.139", pool_type="excluded"),
        PoolDef("10.250.5.190", "10.250.5.199", pool_type="reserved"),
    )
    assert subnet["pools"] == [
        {"pool": "10.250.5.110 - 10.250.5.129", "client-class": "phones"},
        {"pool": "10.250.5.140 - 10.250.5.189", "client-class": "phones"},
    ]


def test_the_control_plane_render_drops_a_covered_pool_and_handles_v6() -> None:
    covered = _render(
        PoolDef("10.250.5.110", "10.250.5.190"),
        PoolDef("10.250.5.100", "10.250.5.200", pool_type="excluded"),
    )
    assert covered["pools"] == []
    v6 = _render(
        PoolDef("2001:db8::100", "2001:db8::1ff"),
        PoolDef("2001:db8::100", "2001:db8::17f", pool_type="excluded"),
        cidr="2001:db8::/64",
    )
    assert v6["pools"] == [{"pool": "2001:db8::180 - 2001:db8::1ff"}]


@pytest.mark.asyncio
async def test_occupancy_and_next_free_address_agree_with_kea(
    db_session: AsyncSession, client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    done = await _import_from_windows(db_session, client, monkeypatch)
    pools = (await db_session.execute(select(DHCPPool))).scalars().all()
    dynamic = next(p for p in pools if p.pool_type == "dynamic")
    scope = (await db_session.execute(select(DHCPScope))).scalar_one()
    subnet = await db_session.get(Subnet, scope.subnet_id)
    assert subnet is not None

    # .110-.190 is 81 addresses, 10 of them excluded.
    occupancy = await compute_pool_occupancy_batch(db_session, [dynamic])
    assert occupancy[dynamic.id].total == 71

    served = await subnet_served_ranges(db_session, subnet.id)
    assert [(e - s + 1) for s, e in served] == [20, 51]

    # An excluded address is free for a static assignment: no pool warning.
    created = await client.post(
        f"/api/v1/ipam/subnets/{subnet.id}/addresses",
        json={"address": "10.250.5.135", "hostname": "ups", "status": "allocated"},
        headers=done["headers"],
    )
    assert created.status_code == 201, created.text
    refused = await client.post(
        f"/api/v1/ipam/subnets/{subnet.id}/addresses",
        json={"address": "10.250.5.140", "hostname": "pooled", "status": "allocated"},
        headers=done["headers"],
    )
    assert refused.status_code == 409, refused.text


@pytest.mark.asyncio
async def test_the_agent_bundle_arrives_already_cut(
    db_session: AsyncSession, client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An agent older than the renderer fix renders dynamic pools as sent."""
    done = await _import_from_windows(db_session, client, monkeypatch, enable_scopes=True)
    server = await db_session.get(DHCPServer, done["kea"].id)
    assert server is not None

    wire = agent_bundle.wire_bundle(await build_config_bundle(db_session, server))

    dynamic = [
        (p["start_ip"], p["end_ip"])
        for p in wire["scopes"][0]["pools"]
        if p["pool_type"] == "dynamic"
    ]
    assert dynamic == [("10.250.5.110", "10.250.5.129"), ("10.250.5.140", "10.250.5.190")]


@pytest.mark.asyncio
async def test_a_bundle_stored_before_the_upgrade_is_stale(
    db_session: AsyncSession, client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The stored bytes still hold the uncut pools and both identifiers, and
    nothing else marks them dirty at an upgrade."""
    done = await _import_from_windows(db_session, client, monkeypatch, enable_scopes=True)
    server = await db_session.get(DHCPServer, done["kea"].id)
    assert server is not None
    await agent_bundle.render_and_store(db_session, server, rendered_by="worker")
    stored = await agent_bundle.load_stored(db_session, server.id)
    assert stored is not None
    await db_session.refresh(server)
    assert agent_bundle.is_current(server, stored)

    stored.renderer_revision = 1  # what 1.1.1 wrote

    assert not agent_bundle.is_current(server, stored)
