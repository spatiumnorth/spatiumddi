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


@pytest.mark.parametrize("logging_on", [False, True], ids=["logging-off", "logging-on"])
async def test_effective_hash_equals_heartbeat_render(
    client: AsyncClient, db_session: AsyncSession, logging_on: bool
) -> None:
    """The Effective page's config_hash is the hash of the body the heartbeat
    ships to the same node — with the drop-log rule on and off."""
    from app.services.appliance.ca import generate_session_token

    h = await _admin(db_session)
    token, token_hash = generate_session_token()
    a = await _appliance(db_session)
    a.session_token_hash = token_hash
    db_session.add(
        PlatformSettings(
            id=1,
            supervisor_registration_enabled=True,
            firewall_enabled=True,
            firewall_logging_enabled=logging_on,
        )
    )
    await db_session.commit()
    hb = await client.post(
        "/api/v1/appliance/supervisor/heartbeat",
        json={"appliance_id": str(a.id), "session_token": token},
    )
    assert hb.status_code == 200, hb.text
    shipped = hb.json()["firewall_settings"]
    assert shipped["enabled"] is True
    r = await client.get(f"{FW}/appliances/{a.id}/effective", headers=h)
    assert r.status_code == 200, r.text
    j = r.json()
    assert j["firewall_conf"] == shipped["firewall_conf"]
    assert j["config_hash"] == shipped["config_hash"] == j["rendered_hash"]
    # The log rule is ours, not the operator's firewall_extra.
    log_lines = [ln for ln in j["firewall_conf"].splitlines() if "spatium-fw: " in ln]
    assert len(log_lines) == (1 if logging_on else 0)
    assert not any("spatium-fw: " in ln for ln in j["layers"]["firewall_extra"])
    assert j["layers"].get("logging", []) == log_lines


async def test_refused_policy_write_publishes_nothing(
    client: AsyncClient, db_session: AsyncSession, wakes: list[tuple[str, ...]]
) -> None:
    """A write that never commits (409 scope collision) wakes nobody."""
    h = await _admin(db_session)
    db_session.add(FirewallPolicy(name="fleet", scope_kind="fleet", enabled=True))
    await db_session.commit()
    r = await client.post(
        f"{FW}/policies", headers=h, json={"name": "f2", "scope_kind": "fleet", "rules": []}
    )
    assert r.status_code == 409, r.text
    assert wakes == []


async def test_policy_generation_read_is_bounded_when_redis_hangs(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A Redis that accepts but never answers costs at most the 0.5 s bound,
    and the cached snapshot is still served (the TTL governs)."""
    import asyncio
    import time

    from app.core import redis_client

    class _Hung:
        async def get(self, _key: str) -> None:
            await asyncio.sleep(30)

    monkeypatch.setattr(redis_client, "shared_async_redis", lambda *_a, **_k: _Hung())
    t0 = time.monotonic()
    assert await firewall_merge._policy_generation() is None
    assert time.monotonic() - t0 < 2.0

    db_session.add(FirewallPolicy(name="fleet", scope_kind="fleet", enabled=True))
    await db_session.commit()
    first = await firewall_merge.load_policy_set(db_session)
    t0 = time.monotonic()
    assert await firewall_merge.load_policy_set(db_session) is first
    assert time.monotonic() - t0 < 2.0


async def test_policy_generation_reuses_one_pooled_client(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Read on every heartbeat render: it must not build (and tear down) a
    fresh Redis client per call, the #3693 cost."""
    from app.core import redis_client

    built: list[int] = []

    class _Client:
        async def get(self, _key: str) -> str:
            return "7"

        async def aclose(self) -> None:
            return None

    def _factory(*_a: object, **_k: object) -> _Client:
        built.append(1)
        return _Client()

    monkeypatch.setattr(redis_client, "make_async_redis", _factory)
    for _ in range(3):
        assert await firewall_merge._policy_generation() == "7"
    assert len(built) == 1
