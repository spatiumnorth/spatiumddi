"""A subnet's domain name is sent to DHCPv4 clients as option 15 (#5895)."""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dhcp import DHCPScope, DHCPServer, DHCPServerGroup
from app.models.ipam import IPBlock, IPSpace, Subnet
from app.services.dhcp.config_bundle import build_config_bundle


async def _v4_scope(
    db: AsyncSession, *, domain: str | None, options: dict[str, Any] | None = None
) -> tuple[DHCPServer, Subnet]:
    grp = DHCPServerGroup(name=f"g-{uuid.uuid4().hex[:6]}", description="")
    db.add(grp)
    await db.flush()
    srv = DHCPServer(
        name=f"s-{uuid.uuid4().hex[:6]}",
        driver="kea",
        host="127.0.0.1",
        port=67,
        server_group_id=grp.id,
    )
    space = IPSpace(name=f"sp-{uuid.uuid4().hex[:6]}", description="")
    db.add_all([srv, space])
    await db.flush()
    block = IPBlock(name="b4", space_id=space.id, network="10.95.0.0/16")
    db.add(block)
    await db.flush()
    subnet = Subnet(
        name="v4", space_id=space.id, block_id=block.id, network="10.95.1.0/24", domain_name=domain
    )
    db.add(subnet)
    await db.flush()
    db.add(
        DHCPScope(
            name="v4-scope",
            group_id=grp.id,
            subnet_id=subnet.id,
            is_active=True,
            options=options or {},
        )
    )
    await db.flush()
    return srv, subnet


@pytest.mark.asyncio
async def test_v4_scope_gets_the_subnet_domain_as_option_15(db_session: AsyncSession) -> None:
    srv, _ = await _v4_scope(db_session, domain="corp.example.com")
    (scope,) = (await build_config_bundle(db_session, srv)).scopes
    assert scope.options["domain-name"] == "corp.example.com"


@pytest.mark.asyncio
async def test_a_scopes_own_domain_name_wins(db_session: AsyncSession) -> None:
    srv, _ = await _v4_scope(
        db_session, domain="corp.example.com", options={"domain-name": "lab.example.net"}
    )
    (scope,) = (await build_config_bundle(db_session, srv)).scopes
    assert scope.options["domain-name"] == "lab.example.net"


@pytest.mark.asyncio
async def test_no_subnet_domain_adds_nothing(db_session: AsyncSession) -> None:
    srv, _ = await _v4_scope(db_session, domain=None)
    (scope,) = (await build_config_bundle(db_session, srv)).scopes
    assert "domain-name" not in scope.options


@pytest.mark.asyncio
async def test_editing_the_subnet_domain_moves_the_etag(db_session: AsyncSession) -> None:
    srv, subnet = await _v4_scope(db_session, domain="corp.example.com")
    before = (await build_config_bundle(db_session, srv)).etag
    subnet.domain_name = "other.example.com"
    await db_session.flush()
    bundle = await build_config_bundle(db_session, srv)
    assert bundle.etag != before
    assert bundle.scopes[0].options["domain-name"] == "other.example.com"


@pytest.mark.asyncio
async def test_an_invalid_subnet_domain_is_not_sent(db_session: AsyncSession) -> None:
    srv, _ = await _v4_scope(db_session, domain='x";}\n')
    (scope,) = (await build_config_bundle(db_session, srv)).scopes
    assert "domain-name" not in scope.options


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "own",
    [
        {"domain_name": "lab.example.net"},
        {"opt-15": "lab.example.net"},
        {"code:15": "lab.example.net"},
        {"option_data": [{"code": 15, "data": "lab.example.net"}]},
        {"option_data": [{"name": "domain-name", "data": "lab.example.net"}]},
    ],
    ids=["snake", "opt-15", "code-15", "raw-code", "raw-name"],
)
async def test_any_spelling_of_option_15_on_the_scope_is_not_duplicated(
    db_session: AsyncSession, own: dict[str, Any]
) -> None:
    srv, _ = await _v4_scope(db_session, domain="corp.example.com", options=dict(own))
    (scope,) = (await build_config_bundle(db_session, srv)).scopes
    assert scope.options == own


@pytest.mark.asyncio
async def test_an_unrelated_option_data_entry_does_not_block_the_default(
    db_session: AsyncSession,
) -> None:
    srv, _ = await _v4_scope(
        db_session,
        domain="corp.example.com",
        options={"option_data": [{"code": 66, "data": "tftp.example.com"}]},
    )
    (scope,) = (await build_config_bundle(db_session, srv)).scopes
    assert scope.options["domain-name"] == "corp.example.com"
