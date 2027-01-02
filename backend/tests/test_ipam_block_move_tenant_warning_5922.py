"""The block-move preview names a tenant boundary it crosses (#5922).

Two spaces can share a name across tenants, and a move into a tenant's space
changes who owns the block, yet the preview said nothing. It now warns when the
target space's tenant differs from the block's current one, naming both, and
stays quiet when they match.
"""

from __future__ import annotations

import uuid

from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.ipam import IPSpace
from app.models.tenant import Tenant
from tests._tenancy_helpers import bearer, make_user
from tests.test_ipam_alias_cname_exclusive_2080 import _headers


async def _setup(db: AsyncSession, src_tenant: str | None, dst_tenant: str | None):
    tenants: dict[str, uuid.UUID] = {}
    for name in {t for t in (src_tenant, dst_tenant) if t}:
        t = Tenant(name=f"{name}-{uuid.uuid4().hex[:6]}")
        db.add(t)
        await db.flush()
        tenants[name] = t.id
    src = IPSpace(
        name="Corporate",
        description="",
        tenant_id=tenants.get(src_tenant) if src_tenant else None,
    )
    dst = IPSpace(
        name="Corporate",
        description="",
        tenant_id=tenants.get(dst_tenant) if dst_tenant else None,
    )
    # Same name on both sides is legal because the tenants differ.
    if src.tenant_id == dst.tenant_id:
        dst.name = "Corporate 2"
    db.add_all([src, dst])
    await db.commit()
    return str(src.id), str(dst.id)


async def _preview(client: AsyncClient, h: dict[str, str], src: str, dst: str) -> list[str]:
    r = await client.post(
        "/api/v1/ipam/blocks",
        headers=h,
        json={"space_id": src, "network": "10.5.0.0/16", "name": "b"},
    )
    assert r.status_code == 201, r.text
    r = await client.post(
        f"/api/v1/ipam/blocks/{r.json()['id']}/move/preview",
        headers=h,
        json={"target_space_id": dst, "target_parent_id": None},
    )
    assert r.status_code == 200, r.text
    return list(r.json()["warnings"])


async def test_preview_warns_when_target_belongs_to_another_tenant(
    client: AsyncClient, db_session: AsyncSession
):
    h = await _headers(db_session)
    src, dst = await _setup(db_session, None, "acme")
    warnings = await _preview(client, h, src, dst)
    joined = " ".join(warnings)
    assert "acme-" in joined
    assert "no tenant (install-wide)" in joined


async def test_preview_warns_between_two_tenants(client: AsyncClient, db_session: AsyncSession):
    h = await _headers(db_session)
    src, dst = await _setup(db_session, "acme", "globex")
    joined = " ".join(await _preview(client, h, src, dst))
    assert "acme-" in joined and "globex-" in joined


async def test_preview_quiet_when_tenants_match(client: AsyncClient, db_session: AsyncSession):
    h = await _headers(db_session)
    src, dst = await _setup(db_session, "acme", "acme")
    assert not any("tenant" in w for w in await _preview(client, h, src, dst))


async def test_preview_quiet_when_neither_has_a_tenant(
    client: AsyncClient, db_session: AsyncSession
):
    h = await _headers(db_session)
    src, dst = await _setup(db_session, None, None)
    assert not any("tenant" in w for w in await _preview(client, h, src, dst))


async def test_preview_does_not_name_tenants_to_a_non_superadmin(
    client: AsyncClient, db_session: AsyncSession
):
    """Tenant names are superadmin-only (GET /tenants refuses everyone else), so
    the warning for an ordinary IPAM admin says a different tenant, unnamed."""
    src, dst = await _setup(db_session, "acme", "globex")
    user = await make_user(db_session)
    await db_session.commit()
    warnings = await _preview(client, bearer(user), src, dst)
    joined = " ".join(warnings)
    assert "different tenant" in joined
    assert "acme-" not in joined and "globex-" not in joined
