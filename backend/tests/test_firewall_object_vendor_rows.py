"""The two cross-vendor firewall-object tools show a vendor's rows only to a
caller who may read that vendor's type, while its integration is on."""

from __future__ import annotations

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.fortinet import FortinetFirewall
from app.models.ipam import IPSpace
from app.models.meraki import MerakiOrg
from app.models.panos import FirewallObject, PANOSFirewall
from app.services.ai.tools import REGISTRY
from tests.row_gate_helpers import builtin, make_user, read, set_modules

VENDORS = {
    "paloalto": "panos_firewall",
    "fortinet": "fortinet_firewall",
    "meraki": "meraki_org",
}


async def _estate(db: AsyncSession) -> dict[str, str]:
    """One firewall per vendor, each with one object, all integrations on.
    Returns vendor -> firewall id."""
    space = IPSpace(name="fw-rows")
    db.add(space)
    await db.flush()
    panos = PANOSFirewall(name="pa", host="pa.example.test", ipam_space_id=space.id)
    fortinet = FortinetFirewall(name="fg", host="fg.example.test", ipam_space_id=space.id)
    meraki = MerakiOrg(name="mx", org_id="1", ipam_space_id=space.id)
    db.add_all([panos, fortinet, meraki])
    await db.flush()
    owners = {
        "paloalto": ("panos_firewall_id", panos.id),
        "fortinet": ("fortinet_firewall_id", fortinet.id),
        "meraki": ("meraki_org_id", meraki.id),
    }
    for n, (vendor, (column, owner_id)) in enumerate(owners.items(), start=1):
        db.add(
            FirewallObject(
                name=f"obj-{vendor}",
                kind="host",
                value=f"10.30.0.{n}",
                resolved_cidr=f"10.30.0.{n}/32",
                **{column: owner_id},
            )
        )
    await set_modules(
        db,
        integrations__paloalto=True,
        integrations__fortinet=True,
        integrations__meraki=True,
    )
    return {vendor: str(owner_id) for vendor, (_, owner_id) in owners.items()}


async def _seen(db: AsyncSession, user, **args: object) -> set[str]:  # type: ignore[no-untyped-def]
    found = await REGISTRY.call("find_firewall_objects", dict(args), db=db, user=user)
    counted = await REGISTRY.call("count_firewall_objects", {}, db=db, user=user)
    if not args:
        assert counted["total"] == counted["unlinked"] == found["count"]
    return {o["source_kind"] for o in found["firewall_objects"]}


@pytest.mark.parametrize("vendor", list(VENDORS))
async def test_one_vendor_grant_shows_that_vendor_alone(
    client: AsyncClient, db_session: AsyncSession, vendor: str
) -> None:
    ids = await _estate(db_session)
    user, headers = await make_user(db_session, read(VENDORS[vendor]))
    assert await _seen(db_session, user) == {vendor}
    for other in set(VENDORS) - {vendor}:
        assert await _seen(db_session, user, source_kind=other) == set()
        assert await _seen(db_session, user, firewall_id=ids[other]) == set()
        counted = await REGISTRY.call(
            "count_firewall_objects", {"firewall_id": ids[other]}, db=db_session, user=user
        )
        assert counted == {"total": 0, "by_kind": {}, "unlinked": 0}
    # The REST doors, for comparison.
    meraki = await client.get(f"/api/v1/meraki/orgs/{ids['meraki']}/objects", headers=headers)
    assert meraki.status_code == (200 if vendor == "meraki" else 403)


@pytest.mark.parametrize("who", ["superadmin", "Viewer"], ids=["superadmin", "viewer"])
async def test_full_readers_see_every_vendor(db_session: AsyncSession, who: str) -> None:
    await _estate(db_session)
    if who == "superadmin":
        user, _ = await make_user(db_session, superadmin=True)
    else:
        user, _ = await make_user(db_session, *builtin(who))
    assert await _seen(db_session, user) == set(VENDORS)


@pytest.mark.parametrize("vendor", list(VENDORS))
async def test_a_switched_off_integration_is_left_out(
    db_session: AsyncSession, vendor: str
) -> None:
    await _estate(db_session)
    await set_modules(db_session, **{f"integrations__{vendor}": False})
    user, _ = await make_user(db_session, superadmin=True)
    assert await _seen(db_session, user) == set(VENDORS) - {vendor}
