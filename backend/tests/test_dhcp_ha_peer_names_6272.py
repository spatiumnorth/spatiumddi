"""A Kea pair whose server names Kea cannot take (#6272).

Kea refuses the whole configuration of a pair when a peer's name starts or ends
with a space, or holds a character above U+00FF. The bundle carries names Kea
can take, the same on both members; the API trims what is typed.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.auth import User
from app.models.dhcp import DHCPAgentBundle, DHCPServer, DHCPServerGroup
from app.services.dhcp.agent_bundle import is_current
from app.services.dhcp.config_bundle import INCREMENTAL_CAPABILITY, build_config_bundle
from app.services.dhcp.ha_members import kea_peer_names

ID_A = uuid.UUID("aaaaaaaa-0000-4000-8000-000000000001")
ID_B = uuid.UUID("bbbbbbbb-0000-4000-8000-000000000002")


def _named(*names: str) -> list[str]:
    servers = [DHCPServer(id=i, name=n) for i, n in zip((ID_A, ID_B), names, strict=False)]
    resolved = kea_peer_names(servers)
    return [resolved[s.id] for s in servers]


@pytest.mark.parametrize(
    "name",
    [
        "kea-b",
        "Kea B",
        "kea\tb",
        "kéa",
        'kea"b',
        # Works in the peers list today: renaming it would split a running pair.
        "kea'b",
        "kea\\b",
        "kea(b),#//",
        "kea-b\u00a0",
        "kea-b\r",
        "ÿ",
        "k" * 255,
    ],
)
def test_a_name_kea_takes_is_left_alone(name: str) -> None:
    assert _named("kea-a", name) == ["kea-a", name]


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        (" kea-b", "kea-b"),
        ("kea-b ", "kea-b"),
        ("\tkea-b\n", "kea-b"),
        ("kea-b \u4e2d", "kea-b-bbbbbbbb"),
        ("kea\u200bb", "keab-bbbbbbbb"),
        ("ke\u0301a", "kea-bbbbbbbb"),
        ("\u0441\u0435\u0440\u0432\u0435\u0440", "server-bbbbbbbb"),
        ("kea-\U0001f600", "kea--bbbbbbbb"),
        (" kea'b", "kea'b"),
        ("\u4e2d'kea", "kea-bbbbbbbb"),
        ("kea\nb", "keab-bbbbbbbb"),
        ("   ", "server-bbbbbbbb"),
    ],
)
def test_a_name_kea_cannot_take_gets_one_it_can(name: str, expected: str) -> None:
    assert _named("kea-a", name) == ["kea-a", expected]


def test_two_members_never_share_a_name() -> None:
    # The member stored under the shared name keeps it, whichever sorts first.
    assert _named("kea", "kea ") == ["kea", "kea-bbbbbbbb"]
    assert _named(" kea", "kea") == ["kea-aaaaaaaa", "kea"]
    assert _named("kea ", " kea") == ["kea-aaaaaaaa", "kea-bbbbbbbb"]
    # Kea tells names apart by case.
    assert _named("kea", "KEA") == ["kea", "KEA"]


async def _pair(db: AsyncSession, *names: str) -> list[DHCPServer]:
    grp = DHCPServerGroup(name=f"g-{uuid.uuid4().hex[:8]}", mode="hot-standby")
    db.add(grp)
    await db.flush()
    servers = [
        DHCPServer(
            id=ident,
            name=name,
            driver="kea",
            host=f"10.0.0.{i}",
            port=67,
            server_group_id=grp.id,
            ha_peer_url=f"http://10.0.0.{i}:8000/",
            agent_capabilities=[INCREMENTAL_CAPABILITY],
            applied_subnet_ids=[i],
            agent_last_seen=datetime.now(UTC),
        )
        for i, (ident, name) in enumerate(zip((ID_A, ID_B), names, strict=True), start=1)
    ]
    db.add_all(servers)
    await db.flush()
    await db.refresh(grp, ["servers"])
    return servers


@pytest.mark.asyncio
async def test_both_members_render_the_same_names(db_session: AsyncSession) -> None:
    a, b = await _pair(db_session, "kea-a ", "\u4e2d")
    first = await build_config_bundle(db_session, a)
    second = await build_config_bundle(db_session, b)

    assert first.failover is not None and second.failover is not None
    assert first.failover.peers == second.failover.peers
    assert [p["name"] for p in first.failover.peers] == ["kea-a", "server-bbbbbbbb"]
    assert first.failover.this_server_name == "kea-a"
    assert second.failover.this_server_name == "server-bbbbbbbb"
    # #3790 — the pair still finds its partner and its own role.
    # #7221 — a primary's list holds its own ids too.
    assert first.incremental == {
        "ok": True,
        "role": "primary",
        "partner_applied_subnet_ids": [1, 2],
    }
    assert second.incremental == {"ok": True, "role": "standby", "partner_applied_subnet_ids": [1]}


def test_a_bundle_stored_before_the_upgrade_is_rendered_again() -> None:
    # #1111 — the agent is served the stored body; one rendered by 1.1.1 still
    # holds the names Kea refuses.
    stored = DHCPAgentBundle(dirty_watermark=0, renderer_revision=1)
    assert not is_current(DHCPServer(bundle_dirty_seq=0), stored)


async def _headers(db: AsyncSession) -> dict[str, str]:
    user = User(
        username=f"u-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.com",
        display_name="Peer Names",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    db.add(user)
    await db.flush()
    return {"Authorization": f"Bearer {create_access_token(str(user.id))}"}


@pytest.mark.asyncio
async def test_the_api_trims_a_typed_name(client: AsyncClient, db_session: AsyncSession) -> None:
    h = await _headers(db_session)
    await db_session.commit()

    async def create(name: str):
        return await client.post(
            "/api/v1/dhcp/servers", headers=h, json={"name": name, "host": "10.0.0.9"}
        )

    made = await create("  kea-one\t")
    assert made.status_code == 201, made.text
    assert made.json()["name"] == "kea-one"
    assert (await create("kea-one ")).status_code == 409
    assert (await create("  ")).status_code == 422

    url = f"/api/v1/dhcp/servers/{made.json()['id']}"
    renamed = await client.put(url, headers=h, json={"name": " kea-two "})
    assert renamed.status_code == 200, renamed.text
    assert renamed.json()["name"] == "kea-two"
    assert (await client.put(url, headers=h, json={"name": " "})).status_code == 422
    assert (await create("kea-three")).status_code == 201
    assert (await client.put(url, headers=h, json={"name": "kea-three "})).status_code == 409


@pytest.mark.asyncio
async def test_editing_another_field_keeps_a_stored_name(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _headers(db_session)
    old = DHCPServer(name="kea-old ", driver="kea", host="10.0.0.7", port=67)
    twin = DHCPServer(name="kea-old", driver="kea", host="10.0.0.8", port=67)
    db_session.add_all([old, twin])
    await db_session.commit()
    url = f"/api/v1/dhcp/servers/{old.id}"

    # The edit dialog sends the name back with every other field.
    r = await client.put(url, headers=h, json={"name": "kea-old ", "description": "rack 4"})

    assert r.status_code == 200, r.text
    assert (r.json()["name"], r.json()["description"]) == ("kea-old ", "rack 4")
