"""A token bound to one subnet finds it in global search when its owner is a
superadmin by the ``is_superadmin`` flag (#6393), and finds nothing else.

The seeded ``admin`` is such an owner: it has the flag and no role.
"""

from __future__ import annotations

import ipaddress
import uuid
from dataclasses import dataclass
from typing import Any

import pytest
import pytest_asyncio
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, generate_api_token, hash_password
from app.models.auth import APIToken, Group, Role, User
from app.models.dns import DNSRecord, DNSServerGroup, DNSZone
from app.models.ipam import CustomFieldDefinition, IPAddress, IPBlock, IPSpace, Subnet
from app.models.ownership import Site
from app.services import feature_modules
from app.services.ai.tools.observability import GlobalSearchArgs, global_search

TAG = "own6393"
EDITOR = [
    {"action": "admin", "resource_type": rt}
    for rt in ("subnet", "ip_block", "ip_space", "ip_address", "dns_zone", "site")
]


@pytest_asyncio.fixture(autouse=True)
async def _reset_module_cache():
    feature_modules.invalidate_cache()
    yield
    feature_modules.invalidate_cache()


@dataclass
class Estate:
    mine: Subnet
    other: Subnet
    zone: DNSZone
    other_zone: DNSZone


async def _estate(db: AsyncSession) -> Estate:
    """One row of most kinds named after ``TAG``, and two subnets and two
    zones, of which a token is bound to one each."""
    space = IPSpace(name=f"{TAG}-space", description="")
    db.add(space)
    await db.flush()
    block = IPBlock(
        space_id=space.id,
        network=ipaddress.ip_network("10.93.0.0/16"),
        name=f"{TAG}-block",
        description="",
        custom_fields={"ticket": f"{TAG}-cf-block"},
    )
    db.add(block)
    await db.flush()
    subnets = []
    for i, label in ((1, "mine"), (2, "other")):
        subnet = Subnet(
            space_id=space.id,
            block_id=block.id,
            network=ipaddress.ip_network(f"10.93.{i}.0/24"),
            name=f"{TAG}-{label}",
            description="",
            status="active",
            custom_fields={"ticket": f"{TAG}-cf-{label}"},
        )
        db.add(subnet)
        await db.flush()
        db.add(
            IPAddress(
                subnet_id=subnet.id,
                address=ipaddress.ip_address(f"10.93.{i}.10"),
                status="allocated",
                hostname=f"{TAG}-host-{label}",
                description="",
            )
        )
        subnets.append(subnet)
    for rtype in ("subnet", "ip_block"):
        db.add(
            CustomFieldDefinition(
                resource_type=rtype,
                name="ticket",
                label="Ticket",
                field_type="text",
                is_searchable=True,
            )
        )
    db.add(Site(name=f"{TAG}-site"))
    group = DNSServerGroup(name=f"{TAG}-group", description="")
    db.add(group)
    await db.flush()
    zones = []
    for label in ("zone", "otherzone"):
        zone = DNSZone(group_id=group.id, name=f"{TAG}-{label}.test", kind="forward")
        db.add(zone)
        await db.flush()
        db.add(
            DNSRecord(
                zone_id=zone.id,
                name=f"{TAG}-rec",
                fqdn=f"{TAG}-rec.{zone.name}",
                record_type="A",
                value="10.93.1.10",
            )
        )
        zones.append(zone)
    await db.flush()
    return Estate(subnets[0], subnets[1], zones[0], zones[1])


async def _owner(
    db: AsyncSession, *, flag: bool = False, permissions: list[dict[str, Any]] | None = None
) -> User:
    tag = uuid.uuid4().hex[:8]
    user = User(
        username=f"u-{tag}",
        email=f"{tag}@example.test",
        display_name="U",
        hashed_password=hash_password("x"),
        is_superadmin=flag,
    )
    db.add(user)
    if permissions is not None:
        group = Group(name=f"g-{tag}", description="")
        group.roles = [Role(name=f"r-{tag}", description="", permissions=permissions)]
        group.users = [user]
        db.add(group)
    await db.flush()
    return user


async def _token(db: AsyncSession, owner: User, grants: list[dict] | None) -> str:
    raw, _prefix, token_hash = generate_api_token()
    db.add(
        APIToken(
            name=f"t-{uuid.uuid4().hex[:6]}",
            token_hash=token_hash,
            prefix=raw[:10],
            scope="user",
            scopes=[],
            resource_grants=grants,
            user_id=owner.id,
            created_by_user_id=owner.id,
            is_active=True,
        )
    )
    await db.flush()
    return raw


def _grant(rtype: str, row: Any, action: str = "read") -> dict:
    return {"action": action, "resource_type": rtype, "resource_id": str(row.id)}


async def _search(client: AsyncClient, token: str, q: str, **params: str) -> list[dict]:
    r = await client.get(
        "/api/v1/search",
        params={"q": q, "limit": "100", **params},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert r.status_code == 200, r.text
    return r.json()["results"]


def _rows(results: list[dict]) -> set[tuple[str, str]]:
    return {(x["type"], x["id"]) for x in results}


async def _types(client: AsyncClient, token: str) -> set[str]:
    r = await client.get("/api/v1/search/types", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 200, r.text
    return {t["type"] for t in r.json()}


# By name, by custom-field value, by CIDR and by an address inside each subnet.
QUERIES = (TAG, f"{TAG}-cf", "10.93.0.0/16", "10.93.1.0/24", "10.93.1.10", "10.93.2.10")


@pytest.mark.parametrize("action", ["read", "write"])
@pytest.mark.parametrize("owner_kind", ["flag_superadmin", "role_superadmin", "editor"])
async def test_subnet_bound_token_finds_its_subnet_and_nothing_else(
    client: AsyncClient, db_session: AsyncSession, owner_kind: str, action: str
) -> None:
    estate = await _estate(db_session)
    owner = await _owner(
        db_session,
        flag=owner_kind == "flag_superadmin",
        permissions={
            "flag_superadmin": None,
            "role_superadmin": [{"action": "*", "resource_type": "*"}],
            "editor": EDITOR,
        }[owner_kind],
    )
    token = await _token(db_session, owner, [_grant("subnet", estate.mine, action)])
    await db_session.commit()
    own = {("subnet", str(estate.mine.id))}

    assert await _types(client, token) == {"subnet"}
    found = {q: _rows(await _search(client, token, q)) for q in QUERIES}
    assert found[TAG] == own
    assert found[f"{TAG}-cf"] == own
    assert found["10.93.0.0/16"] == own
    assert found["10.93.1.0/24"] == own
    assert found["10.93.1.10"] == own
    assert found["10.93.2.10"] == set()
    assert _rows(await _search(client, token, TAG, types="subnet")) == own
    for other in ("block", "space", "site", "ip_address", "dns_zone", "dns_record"):
        assert await _types_filter_rows(client, token, other) <= own, other


async def _types_filter_rows(client: AsyncClient, token: str, types: str) -> set:
    # A filter naming only types the token may not see is dropped, not widened.
    return _rows(await _search(client, token, TAG, types=types))


@pytest.mark.parametrize("dns_enabled", [True, False])
async def test_two_grants_of_different_types(
    client: AsyncClient, db_session: AsyncSession, dns_enabled: bool
) -> None:
    estate = await _estate(db_session)
    owner = await _owner(db_session, flag=True)
    token = await _token(
        db_session,
        owner,
        [_grant("subnet", estate.mine), _grant("dns_zone", estate.zone)],
    )
    if not dns_enabled:
        await feature_modules.set_module_enabled(db_session, "core.dns", False, user_id=None)
    await db_session.commit()
    feature_modules.invalidate_cache()

    own = {("subnet", str(estate.mine.id))}
    if dns_enabled:
        own.add(("dns_zone", str(estate.zone.id)))
    assert _rows(await _search(client, token, TAG)) == own


async def test_sessions_and_unbound_tokens_are_unchanged(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    estate = await _estate(db_session)
    owner = await _owner(db_session, flag=True)
    unbound = await _token(db_session, owner, None)
    await db_session.commit()

    for credential in (create_access_token(str(owner.id)), unbound):
        assert {"subnet", "block", "space", "site", "ip_address", "user"} <= await _types(
            client, credential
        )
        ids = {i for _t, i in _rows(await _search(client, credential, TAG))}
        assert {str(estate.mine.id), str(estate.other.id), str(estate.other_zone.id)} <= ids


async def test_copilot_global_search_finds_the_bound_subnet(db_session: AsyncSession) -> None:
    estate = await _estate(db_session)
    owner = await _owner(db_session, flag=True)
    await db_session.commit()
    await db_session.refresh(owner, ["groups"])
    owner._api_token_resource_grants = [_grant("subnet", estate.mine)]  # type: ignore[attr-defined]

    rows = await global_search(db_session, owner, GlobalSearchArgs(query=TAG, limit=50))

    assert {(r["type"], str(r["id"])) for r in rows} == {("subnet", str(estate.mine.id))}


async def test_disabled_flag_superadmin_gets_no_provider(db_session: AsyncSession) -> None:
    from app.services.search import visible_providers

    estate = await _estate(db_session)
    owner = await _owner(db_session, flag=True)
    await db_session.commit()
    await db_session.refresh(owner, ["groups"])
    owner.is_active = False
    owner._api_token_resource_grants = [_grant("subnet", estate.mine)]  # type: ignore[attr-defined]

    assert "subnet" not in {p.type for p in await visible_providers(db_session, owner)}
