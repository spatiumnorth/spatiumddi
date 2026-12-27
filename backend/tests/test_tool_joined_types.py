"""Three tools name rows of a type their gate does not: each tests that type
inside, keeps the counts and says what it left out."""

from __future__ import annotations

import json
import uuid
from typing import Any

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.circuit import Circuit
from app.models.ipam import IPAddress, IPBlock, IPSpace, Subnet
from app.models.multicast import MulticastDomain, MulticastGroup
from app.models.overlay import OverlayNetwork, OverlaySite
from app.models.ownership import Provider, Site
from app.models.vrf import VRF
from app.services.ai.tools import REGISTRY
from tests.row_gate_helpers import builtin, make_user, read, set_modules


async def _circuit(db: AsyncSession) -> tuple[Circuit, Site]:
    provider = Provider(name="prov")
    site = Site(name="site-marker")
    overlay = OverlayNetwork(name="overlay-marker", kind="sdwan")
    db.add_all([provider, site, overlay])
    await db.flush()
    circuit = Circuit(name="ckt", provider_id=provider.id)
    db.add(circuit)
    await db.flush()
    db.add(
        OverlaySite(
            overlay_network_id=overlay.id,
            site_id=site.id,
            preferred_circuits=[str(circuit.id)],
        )
    )
    await set_modules(db, network__circuit=True)
    return circuit, site


@pytest.mark.parametrize(
    ("extra", "overlay_named", "site_named"),
    [
        ([], False, False),
        (["overlay_network"], True, False),
        (["site"], False, True),
        (["overlay_network", "site"], True, True),
    ],
    ids=["circuit-only", "with-overlay", "with-site", "with-both"],
)
async def test_trace_circuit_impact_names(
    db_session: AsyncSession, extra: list[str], overlay_named: bool, site_named: bool
) -> None:
    circuit, _ = await _circuit(db_session)
    user, _ = await make_user(db_session, read("circuit"), *[read(t) for t in extra])
    out = await REGISTRY.call(
        "trace_circuit_impact", {"circuit": str(circuit.id)}, db=db_session, user=user
    )
    assert (out["overlays_affected"], out["sites_affected"]) == (1, 1)
    assert out["sites_blackholed_if_down"] == 1
    text = json.dumps(out)
    assert ("overlay-marker" in text) is overlay_named
    assert ("overlay_id" in text) is overlay_named
    assert ("site-marker" in text) is site_named
    missing = [
        t for t, named in (("overlay_network", overlay_named), ("site", site_named)) if not named
    ]
    assert out["withheld"] == missing


async def test_trace_circuit_impact_site_grant_on_one_site(db_session: AsyncSession) -> None:
    circuit, site = await _circuit(db_session)
    user, _ = await make_user(db_session, read("circuit"), read("site", site.id))
    out = await REGISTRY.call(
        "trace_circuit_impact", {"circuit": str(circuit.id)}, db=db_session, user=user
    )
    assert out["details"][0]["site_name"] == "site-marker"
    assert out["withheld"] == ["overlay_network"]


async def _address(db: AsyncSession) -> tuple[IPSpace, IPAddress]:
    space = IPSpace(name="sp-switch")
    db.add(space)
    await db.flush()
    block = IPBlock(space_id=space.id, network="10.50.0.0/16", name="b")
    db.add(block)
    await db.flush()
    subnet = Subnet(space_id=space.id, block_id=block.id, network="10.50.1.0/24", name="s")
    db.add(subnet)
    await db.flush()
    ip = IPAddress(subnet_id=subnet.id, address="10.50.1.9", mac_address="02:fd:00:00:00:09")
    db.add(ip)
    await set_modules(db, network__device=True)
    return space, ip


@pytest.mark.parametrize("who", ["devices-only", "one-address", "one-subnet", "Network Editor"])
async def test_find_switchport_ipam_mac(db_session: AsyncSession, who: str) -> None:
    space, ip = await _address(db_session)
    perms: list[dict[str, Any]] = [read("manage_network_devices")]
    if who == "one-address":
        perms.append(read("ip_address", ip.id))
    elif who == "one-subnet":
        perms.append(read("subnet", ip.subnet_id))
    elif who == "Network Editor":
        perms = builtin(who)
    user, _ = await make_user(db_session, *perms)
    out = await REGISTRY.call(
        "find_switchport",
        {"ip": "10.50.1.9", "space_id": str(space.id)},
        db=db_session,
        user=user,
    )
    text = json.dumps(out)
    if who == "devices-only":
        assert "02:fd:00:00:00:09" not in text
        assert out["withheld"] == ["ip_address"]
    else:
        assert out["mac_address"] == "02:fd:00:00:00:09"
        assert out["ip_source"] == "ipam"


async def test_find_switchport_says_the_same_for_an_unknown_address(
    db_session: AsyncSession,
) -> None:
    """The note follows from the caller's grants, not from what IPAM holds."""
    await _address(db_session)
    user, _ = await make_user(db_session, read("manage_network_devices"))
    out = await REGISTRY.call("find_switchport", {"ip": "10.50.1.200"}, db=db_session, user=user)
    assert out["withheld"] == ["ip_address"]


@pytest.mark.parametrize("vrf_reader", [False, True], ids=["multicast-only", "with-vrf"])
async def test_count_multicast_groups_by_vrf_names(
    db_session: AsyncSession, vrf_reader: bool
) -> None:
    space = IPSpace(name=f"sp-{uuid.uuid4().hex[:6]}")
    vrf = VRF(name="vrf-marker")
    db_session.add_all([space, vrf])
    await db_session.flush()
    domain = MulticastDomain(name="d", vrf_id=vrf.id)
    db_session.add(domain)
    await db_session.flush()
    db_session.add(
        MulticastGroup(space_id=space.id, address="239.1.1.1", name="g", domain_id=domain.id)
    )
    await set_modules(db_session, network__multicast=True)
    perms = [read("multicast"), *([read("vrf")] if vrf_reader else [])]
    user, _ = await make_user(db_session, *perms)
    out = await REGISTRY.call("count_multicast_groups_by_vrf", {}, db=db_session, user=user)
    row = next(r for r in out if r["vrf_id"] == str(vrf.id))
    assert row["group_count"] == 1
    assert row["vrf_name"] == ("vrf-marker" if vrf_reader else None)
    assert row.get("withheld") == (None if vrf_reader else ["vrf"])
