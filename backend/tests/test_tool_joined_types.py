"""Tools that name rows of a type their gate does not: each tests that type
inside, keeps the counts and says what it left out."""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime
from typing import Any

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.appliance import ApplianceCertificate
from app.models.asn import ASN
from app.models.circuit import Circuit
from app.models.dns import (
    DNSSecondaryZoneState,
    DNSServer,
    DNSServerGroup,
    DNSServerOptions,
    DNSZone,
)
from app.models.ipam import IPAddress, IPBlock, IPSpace, Subnet
from app.models.multicast import MulticastDomain, MulticastGroup
from app.models.overlay import OverlayNetwork, OverlaySite
from app.models.ownership import Provider, Site
from app.models.vrf import VRF
from app.services.ai.tools import REGISTRY
from app.services.ai.tools.base import ToolPermissionDenied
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
    # A grant on one address opens no REST route to it, so it opens none here.
    if who in ("devices-only", "one-address"):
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


@pytest.mark.parametrize("asn_reader", [False, True], ids=["vrf-only", "with-asns"])
async def test_list_vrfs_as_number_filter(db_session: AsyncSession, asn_reader: bool) -> None:
    """A caller without read on ASNs cannot learn which AS number a VRF has."""
    asn = ASN(number=65001, name="a", kind="private")
    db_session.add(asn)
    await db_session.flush()
    db_session.add(VRF(name="vrf-marker", asn_id=asn.id))
    await set_modules(db_session, network__vrf=True)
    perms = [read("vrf"), *([read("manage_asns")] if asn_reader else [])]
    user, _ = await make_user(db_session, *perms)
    held = await REGISTRY.call("list_vrfs", {"asn_id": "65001"}, db=db_session, user=user)
    unknown = await REGISTRY.call("list_vrfs", {"asn_id": "65002"}, db=db_session, user=user)
    assert unknown["error"] == "No ASN matched '65002'."
    if asn_reader:
        assert [v["name"] for v in held] == ["vrf-marker"]
    else:
        assert held == {**unknown, "error": "No ASN matched '65001'."}
    # By id, as the REST list filters, the VRF reader is answered.
    by_id = await REGISTRY.call("list_vrfs", {"asn_id": str(asn.id)}, db=db_session, user=user)
    assert [v["name"] for v in by_id] == ["vrf-marker"]


@pytest.mark.parametrize("who", ["e911-only", "one-subnet", "Viewer"])
async def test_unbound_voice_subnets_listed_to_their_readers(
    db_session: AsyncSession, who: str
) -> None:
    """The counts cover every voice subnet; the list only readable ones."""
    space = IPSpace(name="sp-voice")
    db_session.add(space)
    await db_session.flush()
    block = IPBlock(space_id=space.id, network="10.70.0.0/16", name="b")
    db_session.add(block)
    await db_session.flush()
    subnets = [
        Subnet(
            space_id=space.id,
            block_id=block.id,
            network=f"10.70.{n}.0/24",
            name=f"voice-{n}",
            subnet_role="voice",
        )
        for n in (1, 2)
    ]
    db_session.add_all(subnets)
    await set_modules(db_session, network__e911=True)
    perms = [read("e911_location")]
    if who == "one-subnet":
        perms.append(read("subnet", subnets[1].id))
    elif who == "Viewer":
        perms = builtin(who)
    user, _ = await make_user(db_session, *perms)
    out = await REGISTRY.call("count_e911_unbound_voice_subnets", {}, db=db_session, user=user)
    assert (out["voice_subnets"], out["unbound"]) == (2, 2)
    listed = {"e911-only": [], "one-subnet": ["voice-2"]}.get(who, ["voice-1", "voice-2"])
    assert sorted(s["name"] for s in out["subnets"]) == listed
    assert out.get("withheld") == (None if who == "Viewer" else ["subnet"])


@pytest.mark.parametrize(
    "extra",
    [None, "certificate_store", "appliance"],
    ids=["group-only", "cert-store", "appliance"],
)
async def test_encrypted_transports_certificate_name(
    db_session: AsyncSession, extra: str | None
) -> None:
    cert = ApplianceCertificate(
        name="cert-marker", source="uploaded", key_encrypted=b"x", subject_cn="dns.example.test"
    )
    group = DNSServerGroup(name="grp-dot")
    db_session.add_all([cert, group])
    await db_session.flush()
    db_session.add(
        DNSServerOptions(group_id=group.id, dot_enabled=True, tls_certificate_id=cert.id)
    )
    await db_session.commit()
    user, _ = await make_user(db_session, read("dns_group"), *([read(extra)] if extra else []))
    out = await REGISTRY.call("find_dns_encrypted_transports", {}, db=db_session, user=user)
    assert out["groups"][0]["tls_certificate_name"] == ("cert-marker" if extra else None)
    assert out.get("withheld") == (None if extra else ["certificate_store"])


@pytest.mark.parametrize(
    ("types", "answered"),
    [
        (("dns_zone",), False),
        (("dns_group",), False),
        (("dns_zone", "dns_group"), True),
        ((), True),  # superadmin
    ],
    ids=["zone-only", "group-only", "both", "superadmin"],
)
async def test_secondary_health_needs_zone_and_group(
    db_session: AsyncSession, types: tuple[str, ...], answered: bool
) -> None:
    group = DNSServerGroup(name=f"g-{uuid.uuid4().hex[:6]}")
    db_session.add(group)
    await db_session.flush()
    server = DNSServer(group_id=group.id, name="SECMARK", driver="bind9", host="192.0.2.53")
    zone = DNSZone(group_id=group.id, name="health.example.", zone_type="primary")
    db_session.add_all([server, zone])
    await db_session.flush()
    db_session.add(
        DNSSecondaryZoneState(server_id=server.id, zone_id=zone.id, reported_at=datetime.now(UTC))
    )
    await db_session.commit()
    user, _ = await make_user(
        db_session, *[{"action": "read", "resource_type": t} for t in types], superadmin=not types
    )
    if types == ("dns_group",):  # the tool's gate already refuses
        with pytest.raises(ToolPermissionDenied):
            await REGISTRY.call("find_dns_secondary_health", {}, db=db_session, user=user)
        return
    out = await REGISTRY.call("find_dns_secondary_health", {}, db=db_session, user=user)
    assert ("SECMARK" in json.dumps(out, default=str)) is answered
    if not answered:
        assert "permission denied" in out[0]["error"]
