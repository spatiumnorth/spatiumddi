"""Scheduled rotation of API tokens and webhook signing secrets (#4738).

The property under test is that a rotation never strands a consumer: the old
value keeps working through an overlap window, the new one is handed over
exactly once, and nothing secret reaches an audit row or a response a second
time.
"""

from __future__ import annotations

import hashlib
import hmac
import uuid
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.crypto import decrypt_str, encrypt_str
from app.core.security import create_access_token, generate_api_token, hash_password
from app.models.audit import AuditLog
from app.models.auth import APIToken, User
from app.models.event_subscription import EventOutbox, EventSubscription
from app.services import event_delivery
from app.services.ai.tools import auth_grants as ag
from app.services.secret_rotation import run_rotation_sweep

_PW = "Owner-pw-rot-1!"
_TOKENS = "/api/v1/api-tokens"
_HOOKS = "/api/v1/webhooks"


@pytest.fixture(autouse=True)
def _budget(monkeypatch: pytest.MonkeyPatch) -> None:
    import app.api.stepup as stepup

    async def _blocked(_user_id: object) -> bool:
        return False

    async def _claim(_user_id: object) -> str | None:
        return "claim"

    async def _settle(_user_id: object, _claim_id: str, *, wrong: bool) -> None:
        return None

    monkeypatch.setattr(stepup, "stepup_password_blocked", _blocked)
    monkeypatch.setattr(stepup, "claim_stepup_attempt", _claim)
    monkeypatch.setattr(stepup, "settle_stepup_attempt", _settle)


async def _user(db: AsyncSession, *, superadmin: bool) -> tuple[User, dict[str, str]]:
    user = User(
        username=f"u-{uuid.uuid4().hex[:6]}",
        email=f"{uuid.uuid4().hex[:6]}@example.test",
        display_name="user",
        hashed_password=hash_password(_PW),
        auth_source="local",
        is_superadmin=superadmin,
        force_password_change=False,
    )
    user.groups = []
    db.add(user)
    await db.commit()
    return user, {"Authorization": f"Bearer {create_access_token(str(user.id))}"}


async def _token(
    db: AsyncSession,
    owner: User,
    *,
    rotation_days: int | None = None,
    age_days: int = 0,
    scopes: list[str] | None = None,
) -> tuple[APIToken, str]:
    raw, _p, h = generate_api_token()
    t = APIToken(
        name="integration",
        token_hash=h,
        prefix=raw[:10],
        scope="user",
        scopes=scopes or [],
        user_id=owner.id,
        created_by_user_id=owner.id,
        is_active=True,
        rotation_days=rotation_days,
    )
    db.add(t)
    await db.flush()
    t.created_at = datetime.now(UTC) - timedelta(days=age_days)
    await db.commit()
    return t, raw


async def _reload(db: AsyncSession, model: type, pk: uuid.UUID):
    obj = await db.get(model, pk, populate_existing=True)
    assert obj is not None
    return obj


async def _works(client: AsyncClient, raw: str) -> bool:
    r = await client.get(_TOKENS, headers={"Authorization": f"Bearer {raw}"})
    return r.status_code == 200


# ── API tokens: rotate now ───────────────────────────────────────────────────


async def test_rotate_now_keeps_old_token_alive_through_overlap(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    owner, headers = await _user(db_session, superadmin=False)
    old, old_raw = await _token(db_session, owner, scopes=["read"])
    r = await client.post(
        f"{_TOKENS}/{old.id}/rotate",
        headers=headers,
        json={"overlap_days": 3, "stepup_password": _PW},
    )
    assert r.status_code == 201, r.text
    body = r.json()
    new_raw = body["token"]
    assert new_raw.startswith("sddi_") and new_raw != old_raw
    assert body["scopes"] == ["read"]

    # Both authenticate during the overlap: nothing is stranded.
    assert await _works(client, old_raw)
    assert await _works(client, new_raw)

    old = await _reload(db_session, APIToken, old.id)
    assert old.successor_token_id == uuid.UUID(body["id"])
    cutoff = old.expires_at
    assert cutoff is not None
    assert timedelta(days=2, hours=23) < cutoff - datetime.now(UTC) < timedelta(days=3, minutes=1)

    # At the cutoff the old one stops by itself; the successor carries on.
    old.expires_at = datetime.now(UTC) - timedelta(seconds=1)
    await db_session.commit()
    assert not await _works(client, old_raw)
    assert await _works(client, new_raw)


async def test_rotate_now_audits_without_any_secret(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    owner, headers = await _user(db_session, superadmin=False)
    old, old_raw = await _token(db_session, owner)
    r = await client.post(
        f"{_TOKENS}/{old.id}/rotate", headers=headers, json={"stepup_password": _PW}
    )
    assert r.status_code == 201, r.text
    new_raw = r.json()["token"]
    rows = (
        (
            await db_session.execute(
                select(AuditLog).where(
                    AuditLog.resource_type == "api_token", AuditLog.action == "rotate"
                )
            )
        )
        .scalars()
        .all()
    )
    assert len(rows) == 1
    dumped = str(rows[0].new_value) + str(rows[0].old_value)
    assert new_raw not in dumped and old_raw not in dumped
    assert rows[0].new_value["trigger"] == "manual"
    assert rows[0].new_value["successor_prefix"] == new_raw[:10]


async def test_rotate_twice_is_refused(client: AsyncClient, db_session: AsyncSession) -> None:
    owner, headers = await _user(db_session, superadmin=False)
    old, _raw = await _token(db_session, owner)
    url = f"{_TOKENS}/{old.id}/rotate"
    assert (
        await client.post(url, headers=headers, json={"stepup_password": _PW})
    ).status_code == 201
    r = await client.post(url, headers=headers, json={"stepup_password": _PW})
    assert r.status_code == 409
    assert "already been rotated" in r.json()["detail"]


async def test_rotate_requires_stepup_and_ownership(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    owner, headers = await _user(db_session, superadmin=False)
    _other, other_headers = await _user(db_session, superadmin=False)
    old, _raw = await _token(db_session, owner)
    url = f"{_TOKENS}/{old.id}/rotate"
    # Someone else's token is a 404, not a 403 (no existence leak).
    r = await client.post(url, headers=other_headers, json={"stepup_password": _PW})
    assert r.status_code == 404
    r = await client.put(
        f"{_TOKENS}/{old.id}/rotation-policy", headers=other_headers, json={"rotation_days": 30}
    )
    assert r.status_code == 404
    # No step-up, no rotation.
    r = await client.post(url, headers=headers, json={})
    assert r.status_code in (401, 403, 422), r.text
    r = await client.post(url, headers=headers, json={"stepup_password": "wrong"})
    assert r.status_code in (401, 403), r.text
    old = await _reload(db_session, APIToken, old.id)
    assert old.successor_token_id is None


async def test_rotating_a_revoked_token_is_refused(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    owner, headers = await _user(db_session, superadmin=False)
    old, _raw = await _token(db_session, owner)
    old.is_active = False
    await db_session.commit()
    r = await client.post(
        f"{_TOKENS}/{old.id}/rotate", headers=headers, json={"stepup_password": _PW}
    )
    assert r.status_code == 409


# ── API tokens: policy ───────────────────────────────────────────────────────


async def test_policy_set_clear_and_bounds(client: AsyncClient, db_session: AsyncSession) -> None:
    owner, headers = await _user(db_session, superadmin=False)
    tok, _raw = await _token(db_session, owner)
    url = f"{_TOKENS}/{tok.id}/rotation-policy"
    r = await client.put(url, headers=headers, json={"rotation_days": 30, "overlap_days": 5})
    assert r.status_code == 200, r.text
    body = r.json()
    assert (body["rotation_days"], body["rotation_overlap_days"]) == (30, 5)
    assert body["next_rotation_at"] is not None
    for bad in ({"rotation_days": 0}, {"rotation_days": 99999}, {"overlap_days": 0}):
        assert (await client.put(url, headers=headers, json=bad)).status_code == 422
    r = await client.put(url, headers=headers, json={"rotation_days": None})
    assert r.status_code == 200
    assert r.json()["rotation_days"] is None
    assert r.json()["next_rotation_at"] is None
    audits = (
        (
            await db_session.execute(
                select(AuditLog).where(
                    AuditLog.resource_type == "api_token", AuditLog.action == "update"
                )
            )
        )
        .scalars()
        .all()
    )
    assert len(audits) == 2


# ── API tokens: the sweep ────────────────────────────────────────────────────


async def test_sweep_rotates_due_token_once_and_owner_collects_once(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    owner, headers = await _user(db_session, superadmin=False)
    due, due_raw = await _token(db_session, owner, rotation_days=30, age_days=31)
    fresh, _ = await _token(db_session, owner, rotation_days=30, age_days=1)
    off, _ = await _token(db_session, owner, rotation_days=None, age_days=400)
    due_id, fresh_id, off_id = due.id, fresh.id, off.id

    first = await run_rotation_sweep(db_session)
    assert first["tokens_rotated"] == 1
    # Idempotent: a second tick finds nothing due.
    assert (await run_rotation_sweep(db_session))["tokens_rotated"] == 0

    for tid in (fresh_id, off_id):
        assert (await _reload(db_session, APIToken, tid)).successor_token_id is None
    due = await _reload(db_session, APIToken, due_id)
    assert due.successor_token_id is not None
    assert due.successor_pickup_pending is True
    assert due.expires_at is not None
    # The escrow is ciphertext, not the raw value.
    assert due.successor_secret_encrypted is not None
    assert b"sddi_" not in bytes(due.successor_secret_encrypted)
    # Old token still works during the overlap.
    assert await _works(client, due_raw)

    # The list shows the pickup as pending, with no value.
    listed = (await client.get(_TOKENS, headers=headers)).json()
    row = next(r for r in listed if r["id"] == str(due.id))
    assert row["successor_pickup_pending"] is True
    assert "token" not in row

    url = f"{_TOKENS}/{due.id}/successor/reveal"
    r = await client.post(url, headers=headers, json={"stepup_password": _PW})
    assert r.status_code == 200, r.text
    new_raw = r.json()["token"]
    assert await _works(client, new_raw)
    assert r.json()["id"] == str(due.successor_token_id)
    # Exactly once.
    r2 = await client.post(url, headers=headers, json={"stepup_password": _PW})
    assert r2.status_code == 409
    assert (await _reload(db_session, APIToken, due.id)).successor_secret_encrypted is None

    audit = (
        (await db_session.execute(select(AuditLog).where(AuditLog.resource_type == "api_token")))
        .scalars()
        .all()
    )
    assert {a.action for a in audit} >= {"rotate", "reveal"}
    assert new_raw not in "".join(str(a.new_value) for a in audit)
    sweep_row = next(a for a in audit if a.action == "rotate")
    assert sweep_row.auth_source == "system"
    assert sweep_row.new_value["trigger"] == "schedule"


async def test_reveal_needs_the_owner_stepup_and_a_pending_successor(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    owner, headers = await _user(db_session, superadmin=False)
    _other, other_headers = await _user(db_session, superadmin=False)
    tok, _raw = await _token(db_session, owner, rotation_days=1, age_days=5)
    await run_rotation_sweep(db_session)
    url = f"{_TOKENS}/{tok.id}/successor/reveal"
    assert (
        await client.post(url, headers=other_headers, json={"stepup_password": _PW})
    ).status_code == 404
    r = await client.post(url, headers=headers, json={"stepup_password": "wrong"})
    assert r.status_code in (401, 403)
    assert (await _reload(db_session, APIToken, tok.id)).successor_pickup_pending is True
    # No pending successor on a plain token.
    plain, _ = await _token(db_session, owner)
    r = await client.post(
        f"{_TOKENS}/{plain.id}/successor/reveal", headers=headers, json={"stepup_password": _PW}
    )
    assert r.status_code == 409


async def test_sweep_skips_inactive_owner_and_expired_token(db_session: AsyncSession) -> None:
    owner, _ = await _user(db_session, superadmin=False)
    gone, _ = await _user(db_session, superadmin=False)
    t1, _ = await _token(db_session, gone, rotation_days=1, age_days=5)
    gone.is_active = False
    t2, _ = await _token(db_session, owner, rotation_days=1, age_days=5)
    t2.expires_at = datetime.now(UTC) - timedelta(hours=1)
    await db_session.commit()
    assert (await run_rotation_sweep(db_session))["tokens_rotated"] == 0
    for t in (t1, t2):
        assert (await _reload(db_session, APIToken, t.id)).successor_token_id is None


async def test_uncollected_successor_is_wiped_when_old_token_expires(
    db_session: AsyncSession,
) -> None:
    owner, _ = await _user(db_session, superadmin=False)
    tok, _ = await _token(db_session, owner, rotation_days=1, age_days=5)
    await run_rotation_sweep(db_session)
    tok = await _reload(db_session, APIToken, tok.id)
    assert tok.successor_secret_encrypted is not None
    tok.expires_at = datetime.now(UTC) - timedelta(minutes=1)
    await db_session.commit()
    assert (await run_rotation_sweep(db_session))["escrow_cleared"] == 1
    assert (await _reload(db_session, APIToken, tok.id)).successor_secret_encrypted is None


async def test_rotated_token_expiry_is_not_a_secret_expiring_alert(
    db_session: AsyncSession,
) -> None:
    from app.models.alerts import AlertRule
    from app.services.alerts import _matching_secret_expiring_subjects

    owner, _ = await _user(db_session, superadmin=False)
    collected, _ = await _token(db_session, owner)
    pending, _ = await _token(db_session, owner, rotation_days=1, age_days=5)
    await run_rotation_sweep(db_session)
    # Mark the first rotated-and-collected by hand: successor set, escrow empty.
    collected.successor_token_id = (await _reload(db_session, APIToken, pending.id)).id
    collected.expires_at = datetime.now(UTC) + timedelta(days=2)
    await db_session.commit()
    rule = AlertRule(name="exp", rule_type="secret_expiring", severity="warning", threshold_days=30)
    subjects = {
        m[0] for m in await _matching_secret_expiring_subjects(db_session, rule, datetime.now(UTC))
    }
    assert f"api_token:{collected.id}" not in subjects
    assert f"api_token:{pending.id}" in subjects


async def test_task_skips_while_maintenance_mode_is_on(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    import app.tasks.secret_rotation as task

    owner, _ = await _user(db_session, superadmin=False)
    tok, _ = await _token(db_session, owner, rotation_days=1, age_days=5)

    @asynccontextmanager
    async def _session():
        yield db_session

    state = {"on": True}

    async def _maint(_db: AsyncSession) -> tuple[bool, str, None]:
        return state["on"], "", None

    monkeypatch.setattr(task, "task_session", _session)
    monkeypatch.setattr(task, "get_maintenance_state", _maint)
    assert await task._sweep() == {"skipped_maintenance": 1}  # noqa: SLF001
    assert (await _reload(db_session, APIToken, tok.id)).successor_token_id is None
    state["on"] = False
    assert (await task._sweep())["tokens_rotated"] == 1  # noqa: SLF001


# ── Webhook signing secrets ──────────────────────────────────────────────────


def _sig(secret: str, ts: str, body: bytes) -> str:
    return (
        "sha256=" + hmac.new(secret.encode(), ts.encode() + b"." + body, hashlib.sha256).hexdigest()
    )


async def _sub(db: AsyncSession, **kw: object) -> tuple[EventSubscription, str]:
    secret = "initial-secret-value"
    sub = EventSubscription(
        name=f"sub-{uuid.uuid4().hex[:6]}",
        url="https://receiver.example.test/hook",
        secret_encrypted=encrypt_str(secret),
        enabled=True,
        **kw,
    )
    db.add(sub)
    await db.commit()
    return sub, secret


async def _deliver(sub: EventSubscription, secret: str) -> httpx.Headers:
    seen: list[httpx.Request] = []

    def _h(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200)

    row = EventOutbox(
        id=uuid.uuid4(),
        subscription_id=sub.id,
        event_type="test.ping",
        payload={"a": 1},
        state="in_flight",
        attempts=0,
        next_attempt_at=datetime.now(UTC),
    )
    async with httpx.AsyncClient(transport=httpx.MockTransport(_h)) as c:
        sc, err = await event_delivery._deliver_one(  # noqa: SLF001
            c, sub, row, secret, "t", event_delivery.overlap_secret(sub)
        )
    assert (sc, err) == (200, None)
    return seen[0].headers


async def test_webhook_rotate_now_dual_signs_during_overlap(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _admin, headers = await _user(db_session, superadmin=True)
    sub, old_secret = await _sub(db_session)
    r = await client.post(
        f"{_HOOKS}/{sub.id}/rotate-secret", headers=headers, json={"overlap_days": 2}
    )
    assert r.status_code == 200, r.text
    body = r.json()
    new_secret = body["secret_plaintext"]
    assert new_secret and new_secret != old_secret
    assert body["overlap_ends_at"] is not None
    assert body["secret_reveal_pending"] is False
    # Not returned again.
    got = (await client.get(f"{_HOOKS}/{sub.id}", headers=headers)).json()
    assert got.get("secret_plaintext") is None
    assert new_secret not in str(got)

    sub = await _reload(db_session, EventSubscription, sub.id)
    h = await _deliver(sub, decrypt_str(sub.secret_encrypted))
    ts = h["x-spatiumddi-timestamp"]
    body_bytes = b'{"a":1}'
    # An unswitched receiver still verifies the primary header with the OLD
    # secret; a switched one verifies -Next with the NEW one.
    assert h["x-spatiumddi-signature"] == _sig(old_secret, ts, body_bytes)
    assert h["x-spatiumddi-signature-next"] == _sig(new_secret, ts, body_bytes)

    # Overlap ends: single signature, now the new secret, no -Next.
    sub.previous_secret_expires_at = datetime.now(UTC) - timedelta(seconds=1)
    await db_session.commit()
    h2 = await _deliver(sub, new_secret)
    assert "x-spatiumddi-signature-next" not in h2
    assert h2["x-spatiumddi-signature"] == _sig(
        new_secret, h2["x-spatiumddi-timestamp"], body_bytes
    )

    audit = (
        (
            await db_session.execute(
                select(AuditLog).where(
                    AuditLog.resource_type == "event_subscription", AuditLog.action == "rotate"
                )
            )
        )
        .scalars()
        .all()
    )
    assert len(audit) == 1
    assert new_secret not in str(audit[0].new_value) and old_secret not in str(audit[0].new_value)


async def test_webhook_rotate_during_open_overlap_is_refused(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _admin, headers = await _user(db_session, superadmin=True)
    sub, _ = await _sub(db_session)
    url = f"{_HOOKS}/{sub.id}/rotate-secret"
    assert (await client.post(url, headers=headers, json={})).status_code == 200
    assert (await client.post(url, headers=headers, json={})).status_code == 409


async def test_webhook_sweep_rotates_once_and_reveals_once(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _admin, headers = await _user(db_session, superadmin=True)
    sub, old_secret = await _sub(db_session, secret_rotation_days=30)
    sub.created_at = datetime.now(UTC) - timedelta(days=31)
    fresh, _ = await _sub(db_session, secret_rotation_days=30)
    off, _ = await _sub(db_session)
    off.created_at = datetime.now(UTC) - timedelta(days=900)
    await db_session.commit()

    assert (await run_rotation_sweep(db_session))["webhooks_rotated"] == 1
    assert (await run_rotation_sweep(db_session))["webhooks_rotated"] == 0
    sub = await _reload(db_session, EventSubscription, sub.id)
    assert sub.secret_reveal_pending is True
    assert decrypt_str(sub.previous_secret_encrypted) == old_secret
    for other in (fresh, off):
        assert (
            await _reload(db_session, EventSubscription, other.id)
        ).previous_secret_encrypted is None

    url = f"{_HOOKS}/{sub.id}/secret/reveal"
    r = await client.post(url, headers=headers)
    assert r.status_code == 200, r.text
    assert r.json()["secret_plaintext"] == decrypt_str(sub.secret_encrypted)
    assert (await client.post(url, headers=headers)).status_code == 409

    # Overlap over: the next sweep drops the old secret.
    sub = await _reload(db_session, EventSubscription, sub.id)
    sub.previous_secret_expires_at = datetime.now(UTC) - timedelta(minutes=1)
    await db_session.commit()
    assert (await run_rotation_sweep(db_session))["overlaps_ended"] == 1
    sub = await _reload(db_session, EventSubscription, sub.id)
    assert sub.previous_secret_encrypted is None and sub.previous_secret_expires_at is None


async def test_webhook_rotation_endpoints_are_superadmin_only(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _u, headers = await _user(db_session, superadmin=False)
    sub, _ = await _sub(db_session, secret_reveal_pending=True)
    for method, path, body in (
        ("put", f"{_HOOKS}/{sub.id}/rotation-policy", {"rotation_days": 10}),
        ("post", f"{_HOOKS}/{sub.id}/rotate-secret", {}),
        ("post", f"{_HOOKS}/{sub.id}/secret/reveal", None),
    ):
        r = await getattr(client, method)(path, headers=headers, json=body)
        assert r.status_code == 403, (path, r.status_code)
    assert (await _reload(db_session, EventSubscription, sub.id)).secret_reveal_pending is True


async def test_webhook_policy_validation_and_manual_secret_resets_rotation(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _admin, headers = await _user(db_session, superadmin=True)
    sub, _ = await _sub(db_session)
    url = f"{_HOOKS}/{sub.id}/rotation-policy"
    for bad in ({"rotation_days": 0}, {"rotation_days": 5000}, {"overlap_days": 91}):
        assert (await client.put(url, headers=headers, json=bad)).status_code == 422
    r = await client.put(url, headers=headers, json={"rotation_days": 14, "overlap_days": 3})
    assert r.status_code == 200
    assert r.json()["next_rotation_at"] is not None
    # A subscription with no secret cannot be put on a schedule.
    nosecret, _ = await _sub(db_session)
    nosecret.secret_encrypted = None
    await db_session.commit()
    r = await client.put(
        f"{_HOOKS}/{nosecret.id}/rotation-policy", headers=headers, json={"rotation_days": 14}
    )
    assert r.status_code == 409
    # An operator-set secret ends any overlap and pending pickup.
    await client.post(f"{_HOOKS}/{sub.id}/rotate-secret", headers=headers, json={})
    r = await client.put(
        f"{_HOOKS}/{sub.id}", headers=headers, json={"secret": "operator-chosen-1"}
    )
    assert r.status_code == 200, r.text
    sub = await _reload(db_session, EventSubscription, sub.id)
    assert sub.previous_secret_encrypted is None
    assert sub.secret_reveal_pending is False


async def test_pending_webhook_secret_raises_secret_expiring_subject(
    db_session: AsyncSession,
) -> None:
    from app.models.alerts import AlertRule
    from app.services.alerts import _matching_secret_expiring_subjects

    sub, _ = await _sub(db_session, secret_rotation_days=1)
    sub.created_at = datetime.now(UTC) - timedelta(days=3)
    await db_session.commit()
    await run_rotation_sweep(db_session)
    rule = AlertRule(name="exp", rule_type="secret_expiring", severity="warning", threshold_days=30)
    subjects = {
        m[0] for m in await _matching_secret_expiring_subjects(db_session, rule, datetime.now(UTC))
    }
    assert f"webhook_secret:{sub.id}" in subjects


# ── MCP ──────────────────────────────────────────────────────────────────────


async def test_find_rotation_policies_has_no_secrets_and_scopes_by_caller(
    db_session: AsyncSession,
) -> None:
    from app.services.ai.tools.base import REGISTRY

    spec = REGISTRY.get("find_rotation_policies")
    assert spec is not None and spec.default_enabled and not spec.writes

    admin, _ = await _user(db_session, superadmin=True)
    member, _ = await _user(db_session, superadmin=False)
    mine, mine_raw = await _token(db_session, member, rotation_days=30, age_days=31)
    theirs, _ = await _token(db_session, admin, rotation_days=30)
    sub, _ = await _sub(db_session, secret_rotation_days=30)
    sub.created_at = datetime.now(UTC) - timedelta(days=31)
    await db_session.commit()
    await run_rotation_sweep(db_session)
    new_secret = decrypt_str(
        (await _reload(db_session, EventSubscription, sub.id)).secret_encrypted
    )
    new_raw = decrypt_str((await _reload(db_session, APIToken, mine.id)).successor_secret_encrypted)

    args = ag.FindRotationPoliciesArgs()
    own = await ag.find_rotation_policies(db_session, member, args)
    assert str(mine.id) in {r["id"] for r in own}
    assert str(theirs.id) not in {r["id"] for r in own}
    assert all(r["kind"] == "api_token" for r in own)

    everything = await ag.find_rotation_policies(db_session, admin, args)
    assert {r["kind"] for r in everything} == {"api_token", "webhook"}
    blob = str(everything) + str(own)
    for secret in (new_secret, new_raw, mine_raw):
        assert secret not in blob
    hook = next(r for r in everything if r["kind"] == "webhook")
    assert hook["pickup_pending"] is True and hook["overlap_ends_at"] is not None
    bad = await ag.find_rotation_policies(
        db_session, admin, ag.FindRotationPoliciesArgs(kind="nope")
    )
    assert "error" in bad[0]


# ── Validator additions ──────────────────────────────────────────────────────


async def test_superadmin_cannot_rotate_or_collect_another_users_token(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    owner, _ = await _user(db_session, superadmin=False)
    _admin, admin_headers = await _user(db_session, superadmin=True)
    tok, _raw = await _token(db_session, owner, rotation_days=1, age_days=5)
    await run_rotation_sweep(db_session)
    r = await client.post(
        f"{_TOKENS}/{tok.id}/successor/reveal", headers=admin_headers, json={"stepup_password": _PW}
    )
    assert r.status_code == 404
    assert (await _reload(db_session, APIToken, tok.id)).successor_pickup_pending is True
    plain, _ = await _token(db_session, owner)
    r = await client.post(
        f"{_TOKENS}/{plain.id}/rotate", headers=admin_headers, json={"stepup_password": _PW}
    )
    assert r.status_code == 404
    # The policy is still the admin's to set.
    r = await client.put(
        f"{_TOKENS}/{plain.id}/rotation-policy", headers=admin_headers, json={"rotation_days": 30}
    )
    assert r.status_code == 200


async def test_pickup_refused_once_old_token_revoked_or_expired(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    owner, headers = await _user(db_session, superadmin=False)
    tok, _ = await _token(db_session, owner, rotation_days=1, age_days=5)
    await run_rotation_sweep(db_session)
    tok = await _reload(db_session, APIToken, tok.id)
    tok.expires_at = datetime.now(UTC) - timedelta(seconds=1)  # sweep has not run yet
    await db_session.commit()
    r = await client.post(
        f"{_TOKENS}/{tok.id}/successor/reveal", headers=headers, json={"stepup_password": _PW}
    )
    assert r.status_code == 409


async def test_sweep_overlap_never_outlasts_the_interval(db_session: AsyncSession) -> None:
    owner, _ = await _user(db_session, superadmin=False)
    tok, _ = await _token(db_session, owner, rotation_days=2, age_days=5)
    tok.rotation_overlap_days = 30
    await db_session.commit()
    await run_rotation_sweep(db_session)
    tok = await _reload(db_session, APIToken, tok.id)
    assert tok.expires_at is not None
    assert tok.expires_at - datetime.now(UTC) < timedelta(days=2, minutes=1)


async def test_webhook_reveal_is_exactly_once(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _admin, headers = await _user(db_session, superadmin=True)
    sub, _ = await _sub(db_session, secret_rotation_days=1, secret_reveal_pending=True)
    url = f"{_HOOKS}/{sub.id}/secret/reveal"
    assert (await client.post(url, headers=headers)).status_code == 200
    assert (await client.post(url, headers=headers)).status_code == 409


async def test_api_token_auth_cannot_collect_a_rotated_secret(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """A leaked token must not be able to renew itself: pickup needs a session."""
    admin, headers = await _user(db_session, superadmin=True)
    tok, raw = await _token(db_session, admin, rotation_days=1, age_days=5)
    sub, _ = await _sub(db_session, secret_rotation_days=1)
    sub.created_at = datetime.now(UTC) - timedelta(days=5)
    await db_session.commit()
    await run_rotation_sweep(db_session)
    bearer = {"Authorization": f"Bearer {raw}"}

    r = await client.post(
        f"{_TOKENS}/{tok.id}/successor/reveal", headers=bearer, json={"stepup_password": _PW}
    )
    assert r.status_code == 403, r.text
    r = await client.post(f"{_HOOKS}/{sub.id}/secret/reveal", headers=bearer)
    assert r.status_code == 403, r.text
    # Nothing was consumed: the interactive owner can still collect both.
    assert (await _reload(db_session, APIToken, tok.id)).successor_pickup_pending is True
    assert (await _reload(db_session, EventSubscription, sub.id)).secret_reveal_pending is True
    r = await client.post(
        f"{_TOKENS}/{tok.id}/successor/reveal", headers=headers, json={"stepup_password": _PW}
    )
    assert r.status_code == 200, r.text
