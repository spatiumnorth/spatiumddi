"""A view change that leaves clients no view answers asks first (#7378).

The first view of a group, made for one network, refused every other client and
was saved without a word.
"""

from __future__ import annotations

import time
import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.auth import User
from app.models.dns import DNSServer, DNSServerGroup, DNSView
from app.services.dns.view_coverage import coverage, loses_clients

CODE = "view_clients_refused"


async def _admin(db: AsyncSession) -> dict[str, str]:
    tag = uuid.uuid4().hex[:8]
    user = User(
        username=f"a-{tag}",
        email=f"{tag}@example.com",
        display_name="A",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    db.add(user)
    await db.flush()
    return {"Authorization": f"Bearer {create_access_token(str(user.id))}"}


async def _group(db: AsyncSession, *, server: bool = True) -> str:
    group = DNSServerGroup(name=f"g-{uuid.uuid4().hex[:6]}", description="")
    db.add(group)
    await db.flush()
    if server:
        db.add(DNSServer(group_id=group.id, name="ns1", driver="bind9", host="127.0.0.1", port=53))
    await db.commit()
    return f"/api/v1/dns/groups/{group.id}"


def _refused(r) -> bool:  # type: ignore[no-untyped-def]
    return r.status_code == 409 and r.json()["detail"]["code"] == CODE


async def _view(
    client: AsyncClient, hdr: dict, base: str, name: str, clients: list[str], **extra: object
):  # type: ignore[no-untyped-def]
    return await client.post(
        f"{base}/views", headers=hdr, json={"name": name, "match_clients": clients, **extra}
    )


@pytest.mark.asyncio
async def test_first_view_for_one_network_asks(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    hdr = await _admin(db_session)
    base = await _group(db_session)

    r = await _view(client, hdr, base, "lan", ["10.20.0.0/16"])
    assert _refused(r), r.text
    assert not (await db_session.scalars(select(DNSView))).all()

    r = await _view(client, hdr, base, "lan", ["10.20.0.0/16"], acknowledge_refused_clients=True)
    assert r.status_code == 201, r.text
    # Already refusing: another narrow view takes nothing away.
    r = await _view(client, hdr, base, "dmz", ["10.30.0.0/16"])
    assert r.status_code == 201, r.text


@pytest.mark.parametrize(
    "clients",
    [
        ["any"],
        [],
        ["0.0.0.0/0", "::/0"],
        ["0.0.0.0/1", "128.0.0.0/1", "::/0"],
        ["!10.0.0.0/8", "10.0.0.0/8", "any"],
    ],
)
@pytest.mark.asyncio
async def test_a_view_that_answers_everyone_is_not_asked(
    client: AsyncClient, db_session: AsyncSession, clients: list[str]
) -> None:
    # The last case excludes 10/8 and re-admits nothing: BIND takes the first match.
    hdr = await _admin(db_session)
    base = await _group(db_session)

    r = await _view(client, hdr, base, "all", clients)
    if clients and clients[0] == "!10.0.0.0/8":
        assert _refused(r), r.text
    else:
        assert r.status_code == 201, r.text


@pytest.mark.asyncio
async def test_one_family_is_not_everyone(client: AsyncClient, db_session: AsyncSession) -> None:
    hdr = await _admin(db_session)
    base = await _group(db_session)
    assert _refused(await _view(client, hdr, base, "v4", ["0.0.0.0/0"]))


@pytest.mark.asyncio
async def test_a_view_tied_to_one_server_address_is_no_catch_all(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    hdr = await _admin(db_session)
    base = await _group(db_session)
    r = await _view(client, hdr, base, "v", ["any"], match_destinations=["192.0.2.1"])
    assert _refused(r), r.text


@pytest.mark.asyncio
async def test_a_group_with_no_server_is_not_asked(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    hdr = await _admin(db_session)
    base = await _group(db_session, server=False)
    r = await _view(client, hdr, base, "lan", ["10.20.0.0/16"])
    assert r.status_code == 201, r.text


@pytest.mark.asyncio
async def test_negation_and_acl_names(client: AsyncClient, db_session: AsyncSession) -> None:
    hdr = await _admin(db_session)
    base = await _group(db_session)
    r = await client.post(
        f"{base}/acls",
        headers=hdr,
        json={"name": "everyone", "entries": [{"value": "any"}]},
    )
    assert r.status_code == 201, r.text
    acl_id = r.json()["id"]
    r = await _view(client, hdr, base, "all", ["everyone"])
    assert r.status_code == 201, r.text

    # Narrowing the ACL the only view cites is the same loss.
    body = {"entries": [{"value": "10.0.0.0/8", "negate": True}, {"value": "any", "order": 1}]}
    r = await client.put(f"{base}/acls/{acl_id}", headers=hdr, json=body)
    assert _refused(r), r.text
    listed = (await client.get(f"{base}/acls", headers=hdr)).json()
    assert [e["value"] for e in listed[0]["entries"]] == ["any"]

    r = await client.put(
        f"{base}/acls/{acl_id}", headers=hdr, json={**body, "acknowledge_refused_clients": True}
    )
    assert r.status_code == 200, r.text


@pytest.mark.asyncio
async def test_edit_and_delete_of_the_catch_all_ask(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    hdr = await _admin(db_session)
    base = await _group(db_session)
    all_id = (await _view(client, hdr, base, "all", ["any"], order=10)).json()["id"]
    lan = await _view(client, hdr, base, "lan", ["10.20.0.0/16"])
    assert lan.status_code == 201, lan.text
    url = f"{base}/views/{all_id}"

    # Order decides which view answers, never whether one does.
    r = await client.put(url, headers=hdr, json={"order": 0})
    assert r.status_code == 200, r.text

    r = await client.put(url, headers=hdr, json={"match_clients": ["192.0.2.0/24"]})
    assert _refused(r), r.text
    r = await client.delete(url, headers=hdr)
    assert _refused(r), r.text
    assert len((await db_session.scalars(select(DNSView))).all()) == 2

    r = await client.delete(url, headers=hdr, params={"acknowledge_refused_clients": True})
    assert r.status_code == 204, r.text
    # The last view goes: the group answers everyone again.
    r = await client.delete(f"{base}/views/{lan.json()['id']}", headers=hdr)
    assert r.status_code == 204, r.text


@pytest.mark.asyncio
async def test_narrowing_with_the_acknowledgement_saves(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    hdr = await _admin(db_session)
    base = await _group(db_session)
    view_id = (await _view(client, hdr, base, "all", ["any"])).json()["id"]
    r = await client.put(
        f"{base}/views/{view_id}",
        headers=hdr,
        json={"match_clients": ["10.20.0.0/16"], "acknowledge_refused_clients": True},
    )
    assert r.status_code == 200, r.text
    assert r.json()["match_clients"] == ["10.20.0.0/16"]


def test_a_long_match_list_is_judged_quickly() -> None:
    """Judged in the request, on the one event loop: 500 ``!`` hosts before
    ``any`` held the whole API for 20 s."""
    hosts = [f"!10.{i >> 8}.{i & 255}.7/32" for i in range(5000)]
    began = time.process_time()
    before = coverage([([*hosts, "any"], [])], {})
    after = coverage([([*hosts[1:], "any"], [])], {})
    assert time.process_time() - began < 5
    # One host less is refused, and the other way round one more.
    assert loses_clients(before, after) is False
    assert loses_clients(after, before) is True


@pytest.mark.parametrize(
    ("clients", "open_to_all"),
    [
        (["0.0.0.0/1", "128.0.0.0/1", "::/0"], True),
        (["0.0.0.0/0"], False),
        (["::/0"], False),
        (["10.0.0.0/8", "!10.0.0.1", "any"], True),
        (["!10.0.0.1", "10.0.0.0/8", "any"], False),
        (["!::1", "any"], False),
    ],
)
def test_what_a_match_list_admits(clients: list[str], open_to_all: bool) -> None:
    assert (coverage([(clients, [])], {}) is None) is open_to_all
