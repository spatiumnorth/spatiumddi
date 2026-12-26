"""An explicit null for a NOT NULL field on an edit route is a 422, not a 500 (#5741).

#1564 gave a few edit handlers the shared ``resolve_update_changes`` guard; 14
others still copied the body straight onto the row, so the null reached
Postgres and came back as an unhandled 500 (or, on the IPAM template edit, as
a 409 "Template name conflict" for a name that conflicted with nothing).
"""

from __future__ import annotations

import importlib
import uuid
from collections.abc import Awaitable, Callable
from decimal import Decimal

import pytest
from httpx import AsyncClient
from sqlalchemy import inspect as sa_inspect
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.crypto import encrypt_str
from app.core.security import create_access_token, hash_password
from app.models.auth import User
from app.models.bgp_looking_glass import LookingGlassCollector
from app.models.conformity import ConformityPolicy
from app.models.dhcp import DHCPMACBlock, DHCPServerGroup
from app.models.dnsbl import DNSBLList
from app.models.firewall import FirewallAlias, FirewallPolicy
from app.models.firewall_feed import FirewallFeed
from app.models.ipam import IPAddress, IPAMTemplate, IPBlock, IPSpace, Subnet
from app.models.multicast import MulticastDomain, MulticastGroup
from app.models.network import NetworkDevice
from app.models.ot import OTDevice, OTZone
from app.models.overlay import ApplicationCategory
from app.models.settings import PlatformSettings

Maker = Callable[[AsyncSession], Awaitable[str]]


def _n() -> str:
    return uuid.uuid4().hex[:8]


async def _conformity(db: AsyncSession) -> str:
    row = ConformityPolicy(name=f"p-{_n()}", target_kind="subnet", check_kind="has_field")
    db.add(row)
    await db.flush()
    return f"/api/v1/conformity/policies/{row.id}"


async def _fw_policy(db: AsyncSession) -> str:
    row = FirewallPolicy(name=f"p-{_n()}", scope_kind="fleet")
    db.add(row)
    await db.flush()
    return f"/api/v1/appliance/firewall/policies/{row.id}"


async def _fw_alias(db: AsyncSession) -> str:
    row = FirewallAlias(name=f"a{_n()}", kind="port", port_members=[80])
    db.add(row)
    await db.flush()
    return f"/api/v1/appliance/firewall/aliases/{row.id}"


async def _application(db: AsyncSession) -> str:
    row = ApplicationCategory(name=f"app-{_n()}")
    db.add(row)
    await db.flush()
    return f"/api/v1/applications/{row.id}"


async def _mac_block(db: AsyncSession) -> str:
    grp = DHCPServerGroup(name=f"g-{_n()}", description="")
    db.add(grp)
    await db.flush()
    row = DHCPMACBlock(group_id=grp.id, mac_address="aa:bb:cc:dd:ee:01", reason="rogue")
    db.add(row)
    await db.flush()
    return f"/api/v1/dhcp/mac-blocks/{row.id}"


async def _dnsbl_list(db: AsyncSession) -> str:
    row = DNSBLList(name=f"l-{_n()}", zone_suffix=f"{_n()}.example.org")
    db.add(row)
    await db.flush()
    return f"/api/v1/dnsbl/lists/{row.id}"


async def _dnsbl_settings(db: AsyncSession) -> str:
    if await db.get(PlatformSettings, 1) is None:
        db.add(PlatformSettings(id=1))
        await db.flush()
    return "/api/v1/dnsbl/settings"


async def _feed(db: AsyncSession) -> str:
    row = FirewallFeed(name=f"f-{_n()}", kind="ip", token_encrypted=encrypt_str("t"))
    db.add(row)
    await db.flush()
    return f"/api/v1/firewall-feeds/feeds/{row.id}"


async def _space(db: AsyncSession) -> IPSpace:
    space = IPSpace(name=f"s-{_n()}")
    db.add(space)
    await db.flush()
    return space


async def _mc_domain(db: AsyncSession) -> str:
    row = MulticastDomain(name=f"d-{_n()}")
    db.add(row)
    await db.flush()
    return f"/api/v1/multicast/domains/{row.id}"


async def _mc_group(db: AsyncSession) -> str:
    space = await _space(db)
    row = MulticastGroup(space_id=space.id, address="239.1.1.1", name=f"g-{_n()}")
    db.add(row)
    await db.flush()
    return f"/api/v1/multicast/groups/{row.id}"


async def _subnet(db: AsyncSession) -> Subnet:
    space = await _space(db)
    block = IPBlock(space_id=space.id, name="b", network="10.0.0.0/16")
    db.add(block)
    await db.flush()
    subnet = Subnet(space_id=space.id, block_id=block.id, name="s", network="10.0.1.0/24")
    db.add(subnet)
    await db.flush()
    return subnet


async def _ot_zone(db: AsyncSession) -> str:
    subnet = await _subnet(db)
    row = OTZone(subnet_id=subnet.id, purdue_level=Decimal("2.0"))
    db.add(row)
    await db.flush()
    return f"/api/v1/ot/zones/{row.id}"


async def _ot_device(db: AsyncSession) -> str:
    subnet = await _subnet(db)
    ip = IPAddress(subnet_id=subnet.id, address="10.0.1.5", status="allocated")
    db.add(ip)
    await db.flush()
    row = OTDevice(ip_address_id=ip.id, ot_protocol="profinet")
    db.add(row)
    await db.flush()
    return f"/api/v1/ot/devices/{row.id}"


async def _template(db: AsyncSession) -> str:
    row = IPAMTemplate(name=f"t-{_n()}", applies_to="subnet")
    db.add(row)
    await db.flush()
    return f"/api/v1/ipam/templates/{row.id}"


async def _collector(db: AsyncSession) -> str:
    row = LookingGlassCollector(name=f"c-{_n()}")
    db.add(row)
    await db.flush()
    return f"/api/v1/looking-glass/collectors/{row.id}"


async def _network_device(db: AsyncSession) -> str:
    space = await _space(db)
    row = NetworkDevice(
        name=f"d-{_n()}", hostname="192.0.2.77", ip_address="192.0.2.77", ip_space_id=space.id
    )
    db.add(row)
    await db.flush()
    return f"/api/v1/network-devices/{row.id}"


# (maker, HTTP method, the NOT NULL fields a client may send as null)
CASES: list[tuple[str, Maker, str, list[str]]] = [
    (
        "conformity",
        _conformity,
        "PATCH",
        ["name", "description", "severity", "enabled", "framework", "check_args"],
    ),
    ("fw-policy", _fw_policy, "PATCH", ["name", "priority", "enabled"]),
    ("fw-alias", _fw_alias, "PATCH", ["port_members", "v4_members"]),
    ("application", _application, "PUT", ["description", "category"]),
    ("mac-block", _mac_block, "PUT", ["description", "enabled"]),
    ("dnsbl-list", _dnsbl_list, "PUT", ["name", "enabled", "return_codes"]),
    (
        "dnsbl-settings",
        _dnsbl_settings,
        "PUT",
        ["dnsbl_monitoring_enabled", "dnsbl_check_interval_hours"],
    ),
    ("feed", _feed, "PUT", ["name", "description", "enabled"]),
    ("mc-domain", _mc_domain, "PUT", ["name", "description", "pim_mode", "tags"]),
    ("mc-group", _mc_group, "PUT", ["name", "address", "tags"]),
    ("ot-zone", _ot_zone, "PUT", ["name", "purdue_level", "tags"]),
    ("ot-device", _ot_device, "PUT", ["ot_protocol", "ot_vendor", "tags"]),
    ("template", _template, "PUT", ["name", "description", "ddns_enabled", "tags"]),
    ("collector", _collector, "PATCH", ["name", "enabled"]),
    # #6519
    ("network-device", _network_device, "PATCH", ["name", "ip_address", "snmp_version"]),
]


async def _headers(db: AsyncSession) -> dict[str, str]:
    user = User(
        username=f"u-{_n()}",
        email=f"{_n()}@example.com",
        display_name="Test",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    db.add(user)
    await db.flush()
    return {"Authorization": f"Bearer {create_access_token(str(user.id))}"}


@pytest.mark.asyncio
@pytest.mark.parametrize("case", CASES, ids=[c[0] for c in CASES])
async def test_null_for_not_null_field_is_422(
    case: tuple[str, Maker, str, list[str]],
    client: AsyncClient,
    db_session: AsyncSession,
) -> None:
    _, make, method, fields = case
    h = await _headers(db_session)
    url = await make(db_session)
    await db_session.commit()
    for field in fields:
        r = await client.request(method, url, json={field: None}, headers=h)
        assert r.status_code == 422, (field, r.status_code, r.text)
        assert field in r.json()["detail"], (field, r.text)


@pytest.mark.asyncio
async def test_nullable_fields_still_clear(client: AsyncClient, db_session: AsyncSession) -> None:
    h = await _headers(db_session)
    url = await _ot_device(db_session)
    await db_session.commit()
    r = await client.put(url, json={"purdue_level": "2"}, headers=h)
    assert r.status_code == 200, r.text
    r = await client.put(url, json={"purdue_level": None, "ot_role": None}, headers=h)
    assert r.status_code == 200, r.text
    assert r.json()["purdue_level"] is None


@pytest.mark.asyncio
async def test_mac_block_null_reason_still_leaves_it(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _headers(db_session)
    url = await _mac_block(db_session)
    await db_session.commit()
    r = await client.put(url, json={"reason": None}, headers=h)
    assert r.status_code == 200, r.text
    assert r.json()["reason"] == "rogue"


@pytest.mark.asyncio
async def test_template_edit_still_conflicts_on_a_duplicate_name(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _headers(db_session)
    url = await _template(db_session)
    other = IPAMTemplate(name="taken", applies_to="subnet")
    db_session.add(other)
    await db_session.commit()
    r = await client.put(url, json={"name": "taken"}, headers=h)
    assert r.status_code == 409, r.text


# case id -> (update schema, ORM model). Used to derive, not hand-list, every
# body field that lands on a NOT NULL column.
def _mod(name: str):  # type: ignore[no-untyped-def]
    return importlib.import_module(f"app.api.v1.{name}")


fw_router = _mod("appliance.firewall")
app_router = _mod("applications.router")
conformity_router = _mod("conformity.router")
mac_router = _mod("dhcp.mac_blocks")
dnsbl_router = _mod("dnsbl.router")
feeds_router = _mod("firewall_feeds.router")
templates_router = _mod("ipam.templates_router")
lg_schemas = _mod("looking_glass.schemas")
mc_router = _mod("multicast.router")
network_schemas = _mod("network.schemas")
ot_router = _mod("ot.router")

SCHEMAS: dict[str, tuple[type, type]] = {
    "conformity": (conformity_router.PolicyUpdate, ConformityPolicy),
    "fw-policy": (fw_router.PolicyUpdate, FirewallPolicy),
    "fw-alias": (fw_router.AliasUpdate, FirewallAlias),
    "application": (app_router.ApplicationUpdate, ApplicationCategory),
    "mac-block": (mac_router.MACBlockUpdate, DHCPMACBlock),
    "dnsbl-list": (dnsbl_router.DNSBLListUpdate, DNSBLList),
    "dnsbl-settings": (dnsbl_router.DNSBLSettingsUpdate, PlatformSettings),
    "feed": (feeds_router.FeedUpdate, FirewallFeed),
    "mc-domain": (mc_router.MulticastDomainUpdate, MulticastDomain),
    "mc-group": (mc_router.MulticastGroupUpdate, MulticastGroup),
    "ot-zone": (ot_router.OTZoneUpdate, OTZone),
    "ot-device": (ot_router.OTDeviceUpdate, OTDevice),
    "template": (templates_router.IPAMTemplateUpdate, IPAMTemplate),
    "collector": (lg_schemas.CollectorUpdate, LookingGlassCollector),
    "network-device": (network_schemas.NetworkDeviceUpdate, NetworkDevice),
}
# NOT NULL columns whose null is deliberately "leave it" (kept from before #5741).
LEAVE_IT = {("mac-block", "reason")}


@pytest.mark.asyncio
@pytest.mark.parametrize("case", CASES, ids=[c[0] for c in CASES])
async def test_every_not_null_body_field_is_refused(
    case: tuple[str, Maker, str, list[str]],
    client: AsyncClient,
    db_session: AsyncSession,
) -> None:
    cid, make, method, _ = case
    schema, model = SCHEMAS[cid]
    cols = {c.key: c for c in sa_inspect(model).columns}
    fields = sorted(
        f
        for f in schema.model_fields  # type: ignore[attr-defined]
        if f in cols and not cols[f].nullable and (cid, f) not in LEAVE_IT
    )
    assert fields
    h = await _headers(db_session)
    url = await make(db_session)
    await db_session.commit()
    for field in fields:
        r = await client.request(method, url, json={field: None}, headers=h)
        assert r.status_code == 422, (field, r.status_code, r.text)
        assert field in r.json()["detail"], (field, r.text)


@pytest.mark.asyncio
async def test_template_edit_unknown_server_group_is_not_a_name_conflict(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _headers(db_session)
    url = await _template(db_session)
    await db_session.commit()
    for field in ("dns_group_id", "dhcp_group_id"):
        r = await client.put(url, json={field: str(uuid.uuid4())}, headers=h)
        assert r.status_code == 422, (field, r.status_code, r.text)
        assert field in r.json()["detail"]


@pytest.mark.asyncio
async def test_mac_block_audit_row_carries_resolved_changes(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    from sqlalchemy import select

    from app.models.audit import AuditLog

    h = await _headers(db_session)
    url = await _mac_block(db_session)
    await db_session.commit()
    r = await client.put(url, json={"reason": None, "description": "x"}, headers=h)
    assert r.status_code == 200, r.text
    row = (
        (
            await db_session.execute(
                select(AuditLog)
                .where(AuditLog.resource_type == "dhcp_mac_block", AuditLog.action == "update")
                .order_by(AuditLog.timestamp.desc())
            )
        )
        .scalars()
        .first()
    )
    assert row is not None
    assert row.new_value == {"description": "x"}
