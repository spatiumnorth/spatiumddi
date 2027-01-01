"""An ACL entry left out over its zone index never widens a list.

A stored ``[!"fe80::1::2%eth0", any]`` must ship as ``none``, not ``any``,
and so must every list that negates an ACL left short that way.
"""

from __future__ import annotations

import uuid

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dns import DNSAcl, DNSAclEntry, DNSServer, DNSServerGroup, DNSServerOptions
from app.services.dns.agent_config import build_config_bundle

#: No address in front of the ``%``, so the entry can only be left out.
BAD = "fe80::1::2%eth0"


async def _bundle(
    db: AsyncSession, acls: dict[str, list[str]], allow_query: list[str], driver: str = "bind9"
) -> tuple[dict[str, list[str]], list[str]]:
    group = DNSServerGroup(name=f"g-{uuid.uuid4().hex[:6]}", description="")
    db.add(group)
    await db.flush()
    server = DNSServer(group_id=group.id, name="ns1", host="192.0.2.53", driver=driver)
    db.add(server)
    for name, values in acls.items():
        acl = DNSAcl(group_id=group.id, name=name)
        db.add(acl)
        await db.flush()
        for order, value in enumerate(values):
            db.add(
                DNSAclEntry(
                    acl_id=acl.id,
                    value=value.removeprefix("!"),
                    negate=value.startswith("!"),
                    order=order,
                )
            )
    db.add(DNSServerOptions(group_id=group.id, allow_query=allow_query))
    await db.flush()
    wire = await build_config_bundle(db, server)
    shipped = {
        a["name"]: [("!" if e["negate"] else "") + e["value"] for e in a["entries"]]
        for a in wire["acls"]
    }
    return shipped, wire["options"]["allow_query"]


@pytest.mark.parametrize("values", [[f"!{BAD}", "any"], ["any", f"!{BAD}"]])
async def test_an_acl_that_lost_a_negated_entry_ships_empty(
    db_session: AsyncSession, values: list[str]
) -> None:
    acls, _ = await _bundle(db_session, {"a": values}, ["a"])
    assert acls == {"a": []}


async def test_a_nested_citation_is_judged_too(db_session: AsyncSession) -> None:
    # ``mid`` cites ``short``, which lost a positive entry; negating ``mid``
    # would now admit more.
    acls, query = await _bundle(
        db_session,
        {"short": [BAD, "10.0.0.1"], "mid": ["short"], "top": ["!mid", "any"]},
        ["top"],
    )
    assert acls["short"] == ["10.0.0.1"]
    assert acls["mid"] == ["short"]
    assert acls["top"] == []


async def test_a_negated_reference_in_the_options_denies(db_session: AsyncSession) -> None:
    _, query = await _bundle(db_session, {"short": [BAD, "10.0.0.1"]}, ["!short", "any"])
    assert query == ["none"]


async def test_a_cycle_ends(db_session: AsyncSession) -> None:
    acls, _ = await _bundle(db_session, {"a": ["b", BAD], "b": ["!a", "any"]}, ["any"])
    assert acls["b"] == []


async def test_a_prefix_shipped_as_its_network_loses_nothing(db_session: AsyncSession) -> None:
    acls, _ = await _bundle(db_session, {"a": ["!10.0.0.5/24", "any"]}, ["a"])
    assert acls == {"a": ["!10.0.0.0/24", "any"]}


async def test_an_address_ships_without_its_zone_index(db_session: AsyncSession) -> None:
    # BIND ignores the index when it matches a client, so nothing is lost and
    # no list may close, or open (``blackhole``), over it.
    acls, query = await _bundle(
        db_session,
        {"office": ["!fe80::1%eth0", "10.0.0.0/8"], "lan": ["fe80::%eth0/64"]},
        ["!fe80::2%eth0", "!office", "lan", "any"],
    )
    assert acls == {"lan": ["fe80::/64"], "office": ["!fe80::1", "10.0.0.0/8"]}
    assert query == ["!fe80::2", "!office", "lan", "any"]
