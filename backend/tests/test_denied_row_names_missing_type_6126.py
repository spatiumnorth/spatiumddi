"""#6126 — the ``denied`` row of a gate that needs several types names the one
the caller lacks, not the first on the route's list."""

from __future__ import annotations

import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.audit import AuditLog

from .test_dns_route_types import _holder, _token, _tree, read

pytestmark = pytest.mark.asyncio


async def _denial(db: AsyncSession, client: AsyncClient, url: str, headers: dict) -> tuple:
    """GET ``url``, expect 403, and return its row's ``(type, display, reason)``."""
    before = set((await db.execute(select(AuditLog.id))).scalars().all())
    r = await client.get(url, headers=headers)
    assert r.status_code == 403, f"{url}: {r.status_code} {r.text[:200]}"
    rows = [
        row
        for row in (await db.execute(select(AuditLog).where(AuditLog.result == "denied")))
        .scalars()
        .all()
        if row.id not in before
    ]
    [row] = rows
    return row.resource_type, row.resource_display, row.error_detail


def _named(rt: str) -> tuple[str, str, str]:
    return rt, f"{rt}:*", f"permission denied (read on {rt})"


@pytest.mark.parametrize(
    ("held", "route", "missing"),
    [
        (("dns_group",), "zone-state", "dns_zone"),
        (("dns_group",), "pending-ops", "dns_record"),
        # Controls: the missing type is the first on the list, or all of them.
        (("dns_zone",), "zone-state", "dns_group"),
        ((), "pending-ops", "dns_group"),
    ],
)
async def test_the_dns_gate_names_the_missing_type(
    db_session: AsyncSession,
    client: AsyncClient,
    held: tuple[str, ...],
    route: str,
    missing: str,
) -> None:
    h = await _holder(db_session, read(*held))
    await db_session.commit()
    url = f"/api/v1/dns/servers/{uuid.uuid4()}/{route}"
    assert await _denial(db_session, client, url, h) == _named(missing)


async def test_the_third_of_three(db_session: AsyncSession, client: AsyncClient) -> None:
    t = await _tree(db_session)
    h = await _holder(db_session, read("dns_zone", "dns_record"))
    await db_session.commit()
    url = f"/api/v1/dns/groups/{t['group']}/zones/{t['zone']}/drift"
    assert await _denial(db_session, client, url, h) == _named("dns_group")


async def test_a_bound_token_is_refused_for_what_it_does_not_cover(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    """The owner is a superadmin, so only the token's grant is short."""
    h = await _token(db_session, [{"action": "read", "resource_type": "dns_group"}])
    await db_session.commit()
    url = f"/api/v1/dns/servers/{uuid.uuid4()}/zone-state"
    assert await _denial(db_session, client, url, h) == _named("dns_zone")


async def test_the_ipam_gate_names_the_missing_type(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    h = await _holder(db_session, read("ip_space", "ip_block"))
    await db_session.commit()
    assert await _denial(db_session, client, "/api/v1/ipam/export", h) == _named("subnet")
