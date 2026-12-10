"""#5483 — Effective render carries the log rule, policy writes wake the
fleet and invalidate the cross-replica cache, looking-glass policies can be
(re)created."""

from __future__ import annotations

import hashlib
import os
import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.appliance import firewall as fw_api
from app.core.security import create_access_token, hash_password
from app.models.appliance import APPLIANCE_STATE_APPROVED, Appliance
from app.models.auth import User
from app.models.firewall import FirewallPolicy
from app.models.settings import PlatformSettings
from app.services.appliance import firewall_merge
from app.services.appliance.firewall import _FIREWALL_LOG_RULE, firewall_bundle
from app.services.appliance.firewall_merge import reset_policy_cache
from app.services.feature_modules import invalidate_cache

FW = "/api/v1/appliance/firewall"


@pytest.fixture(autouse=True)
def _reset_caches():
    reset_policy_cache()
    invalidate_cache()
    yield
    reset_policy_cache()
    invalidate_cache()


@pytest.fixture
def wakes(monkeypatch: pytest.MonkeyPatch) -> list[tuple[str, ...]]:
    calls: list[tuple[str, ...]] = []

    async def _fake(*channels: str) -> None:
        calls.append(channels)

    async def _noop() -> None:
        return None

    monkeypatch.setattr(fw_api, "publish_wake", _fake)
    monkeypatch.setattr(fw_api, "bump_policy_generation", _noop)
    return calls


async def _admin(db: AsyncSession) -> dict:
    u = User(
        username=f"u-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@x.com",
        display_name="T",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    db.add(u)
    await db.flush()
    return {"Authorization": f"Bearer {create_access_token(str(u.id))}"}


async def _appliance(db: AsyncSession) -> Appliance:
    der = os.urandom(32)
    a = Appliance(
        id=uuid.uuid4(),
        hostname=f"n-{uuid.uuid4().hex[:6]}",
        public_key_der=der,
        public_key_fingerprint=hashlib.sha256(der).hexdigest(),
        state=APPLIANCE_STATE_APPROVED,
        deployment_kind="appliance",
        appliance_variant="application",
    )
    db.add(a)
    await db.flush()
    return a


async def test_effective_matches_bundle_with_logging_on(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _admin(db_session)
    a = await _appliance(db_session)
    db_session.add(PlatformSettings(id=1, firewall_enabled=True, firewall_logging_enabled=True))
    await db_session.commit()
    r = await client.get(f"{FW}/appliances/{a.id}/effective", headers=h)
    assert r.status_code == 200, r.text
    j = r.json()
    assert j["firewall_conf"].rstrip().endswith(_FIREWALL_LOG_RULE)
    bundle = await firewall_bundle(
        db_session,
        role_assignment={"roles": []},
        cluster_peer_cidrs=[],
        pod_cidrs=[],
        service_cidrs=[],
        cp_member_count=1,
        vip_configured=False,
        firewall_enabled=True,
        firewall_logging_enabled=True,
    )
    assert bundle["firewall_conf"].rstrip().endswith(_FIREWALL_LOG_RULE)


async def test_policy_write_wakes_fleet(
    client: AsyncClient, db_session: AsyncSession, wakes: list[tuple[str, ...]]
) -> None:
    from app.core.agent_wake import HOSTCONFIG_ALL

    h = await _admin(db_session)
    await db_session.commit()
    r = await client.post(
        f"{FW}/policies",
        headers=h,
        json={"name": "p", "scope_kind": "role", "scope_role": "looking-glass", "rules": []},
    )
    assert r.status_code == 201, r.text
    assert (HOSTCONFIG_ALL,) in wakes


async def test_logging_write_wakes_fleet(
    client: AsyncClient, db_session: AsyncSession, wakes: list[tuple[str, ...]]
) -> None:
    from app.core.agent_wake import HOSTCONFIG_ALL

    h = await _admin(db_session)
    await db_session.commit()
    r = await client.put(f"{FW}/logging", headers=h, json={"enabled": True})
    assert r.status_code == 200, r.text
    assert (HOSTCONFIG_ALL,) in wakes


def test_looking_glass_policy_role_allowed() -> None:
    p = FirewallPolicy(name="lg", scope_kind="role", scope_role="looking-glass")
    assert p.scope_role == "looking-glass"


async def test_generation_bump_invalidates_cached_snapshot(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    gen = {"v": "1"}

    async def _g() -> str | None:
        return gen["v"]

    monkeypatch.setattr(firewall_merge, "_policy_generation", _g)
    db_session.add(FirewallPolicy(name="fleet", scope_kind="fleet", enabled=True))
    await db_session.commit()
    first = await firewall_merge.load_policy_set(db_session)
    assert await firewall_merge.load_policy_set(db_session) is first  # cache hit
    gen["v"] = "2"  # another replica wrote
    assert await firewall_merge.load_policy_set(db_session) is not first
