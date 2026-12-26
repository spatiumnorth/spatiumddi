"""Global search limits its queries to what the caller may read before it cuts
them to the fetch cap (#6497).

Every case puts more than ``FETCH_CAP`` matching rows the caller may not read
in front of the one it may: a cut taken first loses the caller's row, and a
``total_capped`` taken first speaks of rows the caller cannot see.
"""

from __future__ import annotations

import ipaddress
import uuid
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any

import pytest
import pytest_asyncio
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, generate_api_token, hash_password
from app.models.auth import APIToken, Group, Role, User
from app.models.dns import DNSServerGroup, DNSZone
from app.models.ipam import CustomFieldDefinition, IPAddress, IPBlock, IPSpace, Subnet
from app.models.ownership import Site
from app.models.time_bound_grant import TimeBoundGrant
from app.services import feature_modules
from app.services.search.engine import FETCH_CAP

TAG = "cap6497"
OTHERS = FETCH_CAP + 1


@pytest_asyncio.fixture(autouse=True)
async def _reset_module_cache():
    feature_modules.invalidate_cache()
    yield
    feature_modules.invalidate_cache()


async def _estate(db: AsyncSession) -> dict[str, list[Any]]:
    """``OTHERS`` rows of each kind that sort before one more, ``mine``."""
    rows: dict[str, list[Any]] = {k: [] for k in ("space", "block", "subnet", "site")}
    home = IPSpace(name="home", description="")
    db.add(home)
    await db.flush()
    parent = IPBlock(space_id=home.id, network=ipaddress.ip_network("10.0.0.0/8"), name="parent")
    db.add(parent)
    await db.flush()
    for i in range(OTHERS + 1):
        label = "zz-mine" if i == OTHERS else f"aa-{i:03d}"
        space = IPSpace(name=f"{TAG}-{label}", description="")
        block = IPBlock(
            space_id=home.id,
            parent_block_id=parent.id,
            network=ipaddress.ip_network(f"10.{i}.0.0/16"),
            name=f"{TAG}-{label}",
            custom_fields={"ticket": f"{TAG}-cf"},
        )
        db.add_all([space, block])
        await db.flush()
        subnet = Subnet(
            space_id=home.id,
            block_id=block.id,
            network=ipaddress.ip_network(f"10.{i}.1.0/24"),
            name=f"{TAG}-{label}",
            status="active",
            custom_fields={"ticket": f"{TAG}-cf"},
        )
        site = Site(name=f"{TAG}-{label}")
        db.add_all([subnet, site])
        rows["space"].append(space)
        rows["block"].append(block)
        rows["subnet"].append(subnet)
        rows["site"].append(site)
    await db.flush()
    for resource_type in ("subnet", "ip_block", "ip_address"):
        db.add(
            CustomFieldDefinition(
                resource_type=resource_type,
                name="ticket",
                label="Ticket",
                field_type="text",
                is_searchable=True,
            )
        )
    await db.flush()
    return rows


async def _user(db: AsyncSession, permissions: list[dict[str, Any]], *, flag: bool = False) -> User:
    tag = uuid.uuid4().hex[:8]
    user = User(
        username=f"u-{tag}",
        email=f"{tag}@example.test",
        display_name="U",
        hashed_password=hash_password("x"),
        is_superadmin=flag,
    )
    group = Group(name=f"g-{tag}", description="")
    group.roles = [Role(name=f"r-{tag}", description="", permissions=permissions)]
    group.users = [user]
    db.add(group)
    await db.flush()
    return user


async def _token(db: AsyncSession, owner: User, grants: list[dict]) -> str:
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


def _grant(resource_type: str, row: Any) -> dict:
    return {"action": "read", "resource_type": resource_type, "resource_id": str(row.id)}


async def _search(client: AsyncClient, credential: str, q: str, **params: str) -> dict:
    r = await client.get(
        "/api/v1/search",
        params={"q": q, "limit": "100", **params},
        headers={"Authorization": f"Bearer {credential}"},
    )
    assert r.status_code == 200, r.text
    return r.json()


def _answer(body: dict) -> tuple[set[str], int, bool]:
    return {x["id"] for x in body["results"]}, body["total"], body["total_capped"]


# Result type -> the resource type a grant on one row names.
KINDS = {"subnet": "subnet", "block": "ip_block", "space": "ip_space", "site": "site"}


@pytest.mark.parametrize("kind", sorted(KINDS))
async def test_a_grant_on_one_row_finds_it_behind_the_cap(
    client: AsyncClient, db_session: AsyncSession, kind: str
) -> None:
    rows = await _estate(db_session)
    mine = rows[kind][-1]
    user = await _user(db_session, [_grant(KINDS[kind], mine)])
    await db_session.commit()
    session = create_access_token(str(user.id))

    queries = [TAG]
    if kind in ("subnet", "block"):
        queries += ["10.0.0.0/8"]
    for q in queries:
        assert _answer(await _search(client, session, q)) == ({str(mine.id)}, 1, False), q
        narrowed = await _search(client, session, q, types=kind)
        assert _answer(narrowed) == ({str(mine.id)}, 1, False), q


async def test_a_time_bound_grant_is_part_of_the_query(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    rows = await _estate(db_session)
    mine = rows["subnet"][-1]
    user = await _user(db_session, [])
    await db_session.refresh(user, ["groups"])
    db_session.add(
        TimeBoundGrant(
            group_id=user.groups[0].id,
            action="read",
            resource_type="subnet",
            resource_id=str(mine.id),
            expires_at=datetime.now(UTC) + timedelta(hours=1),
        )
    )
    await db_session.commit()

    body = await _search(client, create_access_token(str(user.id)), TAG)
    assert _answer(body) == ({str(mine.id)}, 1, False)


async def test_a_token_bound_to_one_subnet_finds_it_behind_the_cap(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    rows = await _estate(db_session)
    mine = rows["subnet"][-1]
    owner = await _user(db_session, [{"action": "*", "resource_type": "*"}])
    token = await _token(db_session, owner, [_grant("subnet", mine)])
    await db_session.commit()

    for q in (TAG, "10.0.0.0/8", f"{TAG}-cf"):
        assert _answer(await _search(client, token, q)) == ({str(mine.id)}, 1, False), q


async def test_a_token_bound_to_one_zone_finds_it_behind_the_cap(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    group = DNSServerGroup(name="g", description="")
    db_session.add(group)
    await db_session.flush()
    zones = []
    for i in range(OTHERS + 1):
        label = "zz-mine" if i == OTHERS else f"aa-{i:03d}"
        zone = DNSZone(group_id=group.id, name=f"{TAG}-{label}.test", kind="forward")
        db_session.add(zone)
        await db_session.flush()
        zones.append(zone)
    owner = await _user(db_session, [{"action": "*", "resource_type": "*"}])
    token = await _token(db_session, owner, [_grant("dns_zone", zones[-1])])
    await db_session.commit()

    body = await _search(client, token, TAG)
    assert _answer(body) == ({str(zones[-1].id)}, 1, False)


async def test_total_capped_still_speaks_of_the_callers_own_rows(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    rows = await _estate(db_session)
    many = await _user(db_session, [_grant("subnet", s) for s in rows["subnet"][:FETCH_CAP]])
    some = await _user(db_session, [_grant("subnet", s) for s in rows["subnet"][: FETCH_CAP - 1]])
    admin = await _user(db_session, [], flag=True)
    await db_session.commit()

    body = await _search(client, create_access_token(str(many.id)), TAG)
    assert (body["total"], body["total_capped"]) == (FETCH_CAP, True)
    body = await _search(client, create_access_token(str(some.id)), TAG)
    assert (body["total"], body["total_capped"]) == (FETCH_CAP - 1, False)
    body = await _search(client, create_access_token(str(admin.id)), TAG, types="subnet")
    assert (body["total"], body["total_capped"]) == (FETCH_CAP, True)


async def test_custom_field_rows_of_an_unreadable_type_do_not_cap(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """The custom-field pass reads blocks, subnets and addresses; a caller who
    may read only subnets learns nothing about the other two."""
    space = IPSpace(name="s", description="")
    db_session.add(space)
    await db_session.flush()
    block = IPBlock(space_id=space.id, network=ipaddress.ip_network("10.0.0.0/8"), name="b")
    db_session.add(block)
    await db_session.flush()
    subnet = Subnet(
        space_id=space.id,
        block_id=block.id,
        network=ipaddress.ip_network("10.1.0.0/16"),
        name="n",
        status="active",
    )
    db_session.add(subnet)
    await db_session.flush()
    for i in range(OTHERS):
        db_session.add(
            IPAddress(
                subnet_id=subnet.id,
                address=ipaddress.ip_address(f"10.1.0.{i + 1}"),
                status="allocated",
                custom_fields={"ticket": f"{TAG}-cf"},
            )
        )
    db_session.add(
        CustomFieldDefinition(
            resource_type="ip_address",
            name="ticket",
            label="Ticket",
            field_type="text",
            is_searchable=True,
        )
    )
    reader = await _user(db_session, [{"action": "read", "resource_type": "subnet"}])
    admin = await _user(db_session, [], flag=True)
    await db_session.commit()

    body = await _search(client, create_access_token(str(reader.id)), f"{TAG}-cf")
    assert (body["total"], body["total_capped"]) == (0, False)
    # Nor does a type the caller asked to leave out.
    body = await _search(client, create_access_token(str(admin.id)), f"{TAG}-cf", types="subnet")
    assert (body["total"], body["total_capped"]) == (0, False)
    body = await _search(client, create_access_token(str(admin.id)), f"{TAG}-cf")
    assert body["total_capped"] is True


class _CountedList(list):
    reads = 0

    def __iter__(self):
        self.reads += 1
        return super().__iter__()


def test_a_role_naming_many_rows_is_read_a_fixed_number_of_times() -> None:
    """Asking about each named row in turn re-reads the whole role every time:
    seconds of the event loop for a role that names a few thousand."""
    from app.core.permissions import readable_resource_ids

    ids = [str(uuid.UUID(int=i + 1)) for i in range(50)]
    permissions = _CountedList(
        [{"action": "read", "resource_type": "subnet", "resource_id": i} for i in ids]
        + [{"action": "write", "resource_type": "subnet", "resource_id": str(uuid.UUID(int=99))}]
    )
    user = SimpleNamespace(
        is_active=True,
        is_superadmin=False,
        groups=[SimpleNamespace(roles=[SimpleNamespace(permissions=permissions)])],
    )

    assert readable_resource_ids(user, "subnet") == set(ids)  # type: ignore[arg-type]
    assert permissions.reads <= 3
