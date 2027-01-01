"""Address sets are narrowed to the caller's rows before order, cut and count.

The list route and the two Copilot / MCP tools follow one rule, so a set the
caller may not see takes no place in a page, a text search or a total.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from types import SimpleNamespace

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.address_set import AddressSet
from app.models.ipam import IPBlock, IPSpace, Subnet
from app.services.ai.tools import REGISTRY
from app.services.ai.tools.base import ToolPermissionDenied
from app.services.ipam.address_set_visibility import can_read_set, narrow_to_readable_sets
from tests.row_gate_helpers import builtin, grant, make_user, read

URL = "/api/v1/address-sets"


@dataclass
class _Estate:
    a: Subnet
    b: Subnet
    own: AddressSet  # on a; sorts last
    other: AddressSet  # on b; sorts first and shares a text with ``own``


async def _estate(db: AsyncSession) -> _Estate:
    space = IPSpace(name=f"sp-{uuid.uuid4().hex[:6]}")
    db.add(space)
    await db.flush()
    block = IPBlock(space_id=space.id, network="10.20.0.0/16", name="b")
    db.add(block)
    await db.flush()
    subnets = [
        Subnet(space_id=space.id, block_id=block.id, network=f"10.20.{n}.0/24", name=f"s{n}")
        for n in (1, 2)
    ]
    db.add_all(subnets)
    await db.flush()
    sets = [
        AddressSet(
            name=name,
            subnet_id=subnet.id,
            range_kind=kind,
            start_address=f"10.20.{n}.10" if kind == "contiguous" else None,
            end_address=f"10.20.{n}.20" if kind == "contiguous" else None,
            explicit_addresses=[] if kind == "contiguous" else [f"10.20.{n}.10"],
        )
        for n, (name, subnet, kind) in enumerate(
            zip(("zz-side-own", "aa-side-other"), subnets, ("contiguous", "explicit"), strict=True),
            start=1,
        )
    ]
    db.add_all(sets)
    await db.commit()
    return _Estate(subnets[0], subnets[1], sets[0], sets[1])


def _delegate_grants(shape: str, e: _Estate) -> list[dict]:
    on_subnet = read("subnet", e.a.id)
    return {
        "set-admin": [grant("admin", "address_set", e.own.id), on_subnet],
        "set-write": [grant("write", "address_set", e.own.id), on_subnet],
        "set-delete": [grant("delete", "address_set", e.own.id), on_subnet],
        "type-read": [read("address_set"), on_subnet],
    }[shape]


SHAPES = ["set-admin", "set-write", "set-delete", "type-read"]


@pytest.mark.parametrize("shape", SHAPES)
async def test_list_narrows_before_the_cut(
    client: AsyncClient, db_session: AsyncSession, shape: str
) -> None:
    e = await _estate(db_session)
    _, headers = await make_user(db_session, *_delegate_grants(shape, e))
    r = await client.get(URL, params={"search": "side", "limit": 1}, headers=headers)
    assert r.status_code == 200, r.text
    assert [s["name"] for s in r.json()] == ["zz-side-own"]


@pytest.mark.parametrize("shape", SHAPES)
async def test_find_tool_narrows_before_the_cut(db_session: AsyncSession, shape: str) -> None:
    e = await _estate(db_session)
    user, _ = await make_user(db_session, *_delegate_grants(shape, e))
    assert "find_address_sets" in {t.name for t in REGISTRY.callable_by(user, REGISTRY.all())}
    out = await REGISTRY.call(
        "find_address_sets", {"search": "side", "limit": 1}, db=db_session, user=user
    )
    assert [s["name"] for s in out] == ["zz-side-own"]
    count = await REGISTRY.call("count_address_sets", {}, db=db_session, user=user)
    assert count == {"address_sets": 1, "by_range_kind": {"contiguous": 1}}


@pytest.mark.parametrize(
    "who", ["superadmin", "Viewer", "IPAM Editor"], ids=["superadmin", "viewer", "ipam-editor"]
)
async def test_full_readers_see_every_set(
    client: AsyncClient, db_session: AsyncSession, who: str
) -> None:
    await _estate(db_session)
    if who == "superadmin":
        user, headers = await make_user(db_session, superadmin=True)
    else:
        user, headers = await make_user(db_session, *builtin(who))
    r = await client.get(URL, params={"search": "side", "limit": 1}, headers=headers)
    assert [s["name"] for s in r.json()] == ["aa-side-other"]
    out = await REGISTRY.call("find_address_sets", {}, db=db_session, user=user)
    assert [s["name"] for s in out] == ["aa-side-other", "zz-side-own"]
    count = await REGISTRY.call("count_address_sets", {}, db=db_session, user=user)
    assert count["address_sets"] == 2


@pytest.mark.parametrize(
    "role",
    ["Auditor", "Compliance Editor", "Network Editor", "subnet-reader"],
    ids=["auditor", "compliance-editor", "network-editor", "subnet-reader"],
)
async def test_a_role_without_address_sets_gets_no_tool(
    client: AsyncClient, db_session: AsyncSession, role: str
) -> None:
    """As the REST list, which refuses the same callers."""
    await _estate(db_session)
    perms = [read("subnet")] if role == "subnet-reader" else builtin(role)
    user, headers = await make_user(db_session, *perms)
    assert (await client.get(URL, headers=headers)).status_code == 403
    for name in ("find_address_sets", "count_address_sets"):
        with pytest.raises(ToolPermissionDenied):
            await REGISTRY.call(name, {}, db=db_session, user=user)


async def test_address_set_editor_without_subnet_read_sees_nothing(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    await _estate(db_session)
    user, headers = await make_user(db_session, *builtin("Address Set Editor"))
    assert (await client.get(URL, headers=headers)).json() == []
    assert await REGISTRY.call("find_address_sets", {}, db=db_session, user=user) == []


async def test_a_role_naming_many_subnets_binds_one_array(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    e = await _estate(db_session)
    many = [read("subnet", uuid.uuid4()) for _ in range(3000)]
    user, headers = await make_user(db_session, read("address_set"), read("subnet", e.a.id), *many)
    stmt = narrow_to_readable_sets(select(AddressSet), user)
    assert len(stmt.compile().params) == 1
    r = await client.get(URL, headers=headers)
    assert [s["name"] for s in r.json()] == ["zz-side-own"]


@pytest.mark.parametrize(
    "case",
    ["type-read", "set-read", "write-only", "type-write-only", "time-bound"]
    + ["token-subnet-a", "token-set-own", "token-read-only-set", "token-other-type"],
)
async def test_the_query_and_the_row_rule_agree(db_session: AsyncSession, case: str) -> None:
    e = await _estate(db_session)
    everything = [read("subnet"), grant("admin", "address_set")]
    perms = {
        "type-read": [read("address_set"), read("subnet")],
        "set-read": [read("address_set", e.own.id), read("subnet", e.b.id)],
        "write-only": [grant("write", "address_set", e.other.id), read("subnet")],
        "type-write-only": [grant("write", "address_set"), read("subnet", e.a.id)],
        "time-bound": [grant("write", "address_set", e.own.id)],
    }.get(case, everything)
    user, _ = await make_user(db_session, *perms)
    if case == "time-bound":
        user._active_time_bound_grants = [  # type: ignore[attr-defined]
            SimpleNamespace(action="read", resource_type="subnet", resource_id=str(e.a.id))
        ]
    tokens = {
        "token-subnet-a": [read("subnet", e.a.id), read("address_set")],
        "token-set-own": [read("subnet"), grant("write", "address_set", e.own.id)],
        "token-read-only-set": [read("subnet"), read("address_set", e.own.id)],
        "token-other-type": [read("dns_zone", uuid.uuid4())],
    }
    if case in tokens:
        user._api_token_resource_grants = tokens[case]  # type: ignore[attr-defined]
    rows = (await db_session.execute(select(AddressSet))).scalars().all()
    narrowed = await db_session.execute(narrow_to_readable_sets(select(AddressSet), user))
    assert {r.id for r in narrowed.scalars()} == {r.id for r in rows if can_read_set(user, r)}
