"""Every password check inside a session follows the same attempt limit and audit rule.

Change password, appliance delete, permanent delete and factory reset spend
the per-account step-up budget (``app.core.auth_throttle``), claim it before
the password is checked, and audit a refusal. These run against the real
Redis budget, keyed by a fresh account per test.
"""

from __future__ import annotations

import ast
import asyncio
import uuid
from collections.abc import AsyncGenerator, Awaitable, Callable
from pathlib import Path
from typing import Any

import pyotp
import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

import app.core.auth_throttle as throttle
from app.api.v1.admin.feature_modules import BREAK_GLASS_PHRASE
from app.core.security import create_access_token, generate_api_token, hash_password
from app.db import get_db
from app.main import app
from app.models.appliance import APPLIANCE_STATE_REVOKED, Appliance
from app.models.audit import AuditLog
from app.models.auth import APIToken, User
from app.services.factory_reset.sections import FACTORY_SECTIONS_BY_KEY
from app.services.mfa import encrypt_secret, generate_secret

_PW = "Current-pw-limit-1!"
_NEW = "Brand-new-pw-limit-2!"
_CHANGE = "/api/v1/auth/change-password"
_RESET = "/api/v1/system/factory-reset/execute"
_WRONG_CHANGE = {"current_password": "nope", "new_password": _NEW}


async def _user(db: AsyncSession, **kwargs: Any) -> tuple[User, dict[str, str]]:
    fields: dict[str, Any] = {
        "username": f"u-{uuid.uuid4().hex[:8]}",
        "email": f"{uuid.uuid4().hex[:8]}@example.test",
        "display_name": "u",
        "auth_source": "local",
        "hashed_password": hash_password(_PW),
        "is_superadmin": True,
    }
    fields.update(kwargs)
    user = User(**fields)
    user.groups = []
    db.add(user)
    await db.commit()
    return user, {"Authorization": f"Bearer {create_access_token(str(user.id))}"}


async def _appliance(db: AsyncSession) -> Appliance:
    der = uuid.uuid4().bytes * 3
    row = Appliance(
        hostname="limit-node",
        public_key_der=der,
        public_key_fingerprint=uuid.uuid4().hex * 2,
        state=APPLIANCE_STATE_REVOKED,
    )
    db.add(row)
    await db.commit()
    return row


async def _denials(db: AsyncSession, user: User, action: str) -> list[str | None]:
    rows = await db.execute(
        select(AuditLog.error_detail).where(
            AuditLog.user_id == user.id,
            AuditLog.action == action,
            AuditLog.result == "denied",
        )
    )
    return sorted(rows.scalars().all(), key=str)


async def _own_sessions() -> AsyncGenerator[AsyncSession, None]:
    """A session per request, so requests can really run side by side."""
    from tests.conftest import _TestSessionLocal  # noqa: PLC0415

    async with _TestSessionLocal() as session:
        yield session


# ── change password ───────────────────────────────────────────────────


async def test_change_password_stops_after_five_wrong_answers(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    user, headers = await _user(db_session, is_superadmin=False)

    for _ in range(5):
        r = await client.post(_CHANGE, headers=headers, json=_WRONG_CHANGE)
        assert r.status_code == 400, r.text
        assert r.json() == {"detail": "Current password is incorrect"}

    # Spent: the right password is not looked at either.
    for current in ("nope", _PW):
        r = await client.post(
            _CHANGE, headers=headers, json={"current_password": current, "new_password": _NEW}
        )
        assert r.status_code == 429, r.text
        assert r.json()["detail"].startswith("Too many incorrect attempts. Try again in 15 ")
        assert 0 < int(r.headers["Retry-After"]) <= 900

    assert await _denials(db_session, user, "change_password") == (
        ["bad_credential"] * 5 + ["stepup_blocked"] * 2
    )
    # The same budget as every other check of the account.
    r = await client.post("/api/v1/auth/mfa/enroll/begin", headers=headers, json={"password": _PW})
    assert r.status_code == 429, r.text


async def test_a_forced_change_still_works_and_a_refused_new_password_costs_nothing(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    user, headers = await _user(db_session, force_password_change=True)

    for _ in range(8):
        r = await client.post(
            _CHANGE, headers=headers, json={"current_password": _PW, "new_password": "x"}
        )
        assert r.status_code == 400 and r.json()["detail"]["reason"] == "password_policy", r.text
    for _ in range(4):
        r = await client.post(_CHANGE, headers=headers, json=_WRONG_CHANGE)
        assert r.status_code == 400, r.text

    r = await client.post(
        _CHANGE, headers=headers, json={"current_password": _PW, "new_password": _NEW}
    )
    assert r.status_code == 200, r.text
    await db_session.refresh(user)
    assert user.force_password_change is False
    assert await _denials(db_session, user, "change_password") == ["bad_credential"] * 4


async def test_right_answers_leave_no_window_running(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    user, headers = await _user(db_session)
    r = await client.post(
        _CHANGE, headers=headers, json={"current_password": _PW, "new_password": "x"}
    )
    assert r.status_code == 400, r.text
    redis = throttle.make_async_redis(throttle.settings.redis_url)
    try:
        assert await redis.exists(throttle._stepup_key(user.id)) == 0
    finally:
        await redis.aclose()


async def test_an_api_token_spends_the_same_budget(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    user, headers = await _user(db_session)
    raw, prefix, digest = generate_api_token()
    db_session.add(
        APIToken(
            name="t", token_hash=digest, prefix=prefix, user_id=user.id, created_by_user_id=user.id
        )
    )
    await db_session.commit()
    bearer = {"Authorization": f"Bearer {raw}"}

    for _ in range(5):
        r = await client.post(_CHANGE, headers=bearer, json=_WRONG_CHANGE)
        assert r.status_code == 400, r.text
    r = await client.post(_CHANGE, headers=headers, json=_WRONG_CHANGE)
    assert r.status_code == 429, r.text


async def test_an_account_without_a_local_password_is_refused_as_before(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    user, headers = await _user(db_session, auth_source="oidc", hashed_password=None)
    row = await _appliance(db_session)

    for _ in range(7):
        r = await client.post(_CHANGE, headers=headers, json=_WRONG_CHANGE)
        assert r.status_code == 400, r.text
        r = await client.request(
            "DELETE",
            f"/api/v1/appliance/appliances/{row.id}",
            headers=headers,
            json={"password": "nope"},
        )
        assert r.status_code == 403, r.text
    assert await _denials(db_session, user, "change_password") == ["no_local_password"] * 7


async def test_change_password_waits_while_the_budget_cannot_be_read(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    user, headers = await _user(db_session)
    before = user.hashed_password

    def _down(*_a: object, **_k: object) -> object:
        raise ConnectionError("redis down")

    monkeypatch.setattr(throttle, "make_async_redis", _down)
    r = await client.post(
        _CHANGE, headers=headers, json={"current_password": _PW, "new_password": _NEW}
    )

    assert r.status_code == 503, r.text
    assert r.headers["Retry-After"] == "60"
    await db_session.refresh(user)
    assert user.hashed_password == before


# ── appliance delete and permanent delete ─────────────────────────────


@pytest.mark.parametrize(
    ("method", "suffix", "action", "right_status"),
    [
        ("DELETE", "", "appliance.delete_denied", 200),
        ("POST", "/permanent-delete", "appliance.permanent_delete_denied", 204),
    ],
)
async def test_appliance_delete_stops_after_five_wrong_answers(
    client: AsyncClient,
    db_session: AsyncSession,
    method: str,
    suffix: str,
    action: str,
    right_status: int,
) -> None:
    user, headers = await _user(db_session)
    row = await _appliance(db_session)

    async def _send(appliance_id: object, password: str) -> Any:
        return await client.request(
            method,
            f"/api/v1/appliance/appliances/{appliance_id}{suffix}",
            headers=headers,
            json={"password": password},
        )

    # Right answers cost nothing, whether or not the row exists.
    for _ in range(7):
        r = await _send(uuid.uuid4(), _PW)
        assert r.status_code == 404, r.text
    for _ in range(5):
        r = await _send(row.id, "nope")
        assert r.status_code == 403, r.text
        assert r.json() == {"detail": "Current password incorrect."}
    r = await _send(row.id, _PW)
    assert r.status_code == 429, r.text
    assert int(r.headers["Retry-After"]) > 0
    assert await db_session.get(Appliance, row.id, populate_existing=True) is not None
    assert await _denials(db_session, user, action) == ["bad_password"] * 5 + ["stepup_blocked"]

    redis = throttle.make_async_redis(throttle.settings.redis_url)
    try:
        await redis.delete(throttle._stepup_key(user.id))  # the window passing
    finally:
        await redis.aclose()
    r = await _send(row.id, _PW)
    assert r.status_code == right_status, r.text


# ── factory reset ─────────────────────────────────────────────────────


async def test_factory_reset_stops_after_five_wrong_answers(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    user, headers = await _user(db_session)

    def _body(password: str) -> dict[str, Any]:
        # No backup target and no acknowledgement: a right password stops at
        # the 412 gate, so nothing here can wipe anything.
        return {
            "section_keys": ["dns"],
            "password": password,
            "confirm_phrases": {"dns": FACTORY_SECTIONS_BY_KEY["dns"].phrase},
        }

    for _ in range(7):
        r = await client.post(_RESET, headers=headers, json=_body(_PW))
        assert r.status_code == 412, r.text
    for _ in range(5):
        r = await client.post(_RESET, headers=headers, json=_body("nope"))
        assert r.status_code == 401, r.text
        assert r.json() == {"detail": "password does not match this user's account"}
    r = await client.post(_RESET, headers=headers, json=_body(_PW))
    assert r.status_code == 429, r.text
    assert int(r.headers["Retry-After"]) > 0
    assert await _denials(db_session, user, "factory_reset_denied") == (
        ["bad_credential"] * 5 + ["stepup_blocked"]
    )


# ── MFA changes ───────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("path", "action"),
    [
        ("/mfa/disable", "mfa.disable"),
        ("/mfa/recovery-codes/regenerate", "mfa.recovery_regenerate"),
    ],
)
async def test_a_wrong_password_on_an_mfa_change_is_audited(
    client: AsyncClient, db_session: AsyncSession, path: str, action: str
) -> None:
    user, headers = await _user(db_session)
    user.totp_enabled = True
    user.totp_secret_encrypted = encrypt_secret(generate_secret())
    await db_session.commit()

    statuses = []
    for _ in range(6):
        r = await client.post(
            f"/api/v1/auth{path}", headers=headers, json={"password": "nope", "code": "000000"}
        )
        statuses.append(r.status_code)

    assert statuses == [403] * 5 + [429]
    assert await _denials(db_session, user, action) == ["bad_credential"] * 5 + ["stepup_blocked"]


# ── requests sent together ────────────────────────────────────────────

_WRONG_CODE = "000000"


async def _external(db: AsyncSession) -> tuple[User, dict[str, str], str]:
    """A directory account: its step-up is the authenticator code alone."""
    secret = generate_secret()
    user, headers = await _user(
        db,
        auth_source="radius",
        hashed_password=None,
        totp_enabled=True,
        totp_secret_encrypted=encrypt_secret(secret),
    )
    return user, headers, secret


Send = Callable[[], Awaitable[Any]]


async def _wrong_answer_site(client: AsyncClient, db: AsyncSession, site: str) -> Send:
    """One request that brings a wrong answer to ``site``."""

    def _post(url: str, headers: dict[str, str], body: dict[str, Any]) -> Send:
        return lambda: client.post(url, headers=headers, json=body)

    mint = "/api/v1/api-tokens"
    if site.startswith("external-"):
        _, headers, _ = await _external(db)
        if site == "external-step-up":
            return _post(mint, headers, {"name": "t", "stepup_totp_code": _WRONG_CODE})
        path = "disable" if site == "external-disable" else "recovery-codes/regenerate"
        return _post(f"/api/v1/auth/mfa/{path}", headers, {"code": _WRONG_CODE})

    user, headers = await _user(db)
    if site == "step-up":
        return _post(mint, headers, {"name": "t", "stepup_password": "nope"})
    if site == "change-password":
        return _post(_CHANGE, headers, _WRONG_CHANGE)
    if site in ("delete", "permanent-delete"):
        url = f"/api/v1/appliance/appliances/{uuid.uuid4()}"
        if site == "delete":
            return lambda: client.request("DELETE", url, headers=headers, json={"password": "nope"})
        return _post(f"{url}/permanent-delete", headers, {"password": "nope"})
    if site == "factory-reset":
        return _post(
            _RESET,
            headers,
            {
                "section_keys": ["dns"],
                "password": "nope",
                "confirm_phrases": {"dns": FACTORY_SECTIONS_BY_KEY["dns"].phrase},
            },
        )
    if site == "enrol-begin":
        return _post("/api/v1/auth/mfa/enroll/begin", headers, {"password": "nope"})
    if site == "break-glass":
        return _post(
            "/api/v1/admin/feature-modules/break-glass",
            headers,
            {"kind": "disable_module", "password": "nope", "confirm_phrase": BREAK_GLASS_PHRASE},
        )
    user.totp_secret_encrypted = encrypt_secret(generate_secret())
    if site == "enrol-verify":
        await db.commit()
        return _post("/api/v1/auth/mfa/enroll/verify", headers, {"code": _WRONG_CODE})
    user.totp_enabled = True
    await db.commit()
    path = "disable" if site == "disable" else "recovery-codes/regenerate"
    return _post(f"/api/v1/auth/mfa/{path}", headers, {"password": "nope", "code": _WRONG_CODE})


@pytest.mark.parametrize(
    "site",
    [
        "step-up",
        "external-step-up",
        "change-password",
        "delete",
        "permanent-delete",
        "factory-reset",
        "enrol-begin",
        "enrol-verify",
        "disable",
        "regenerate",
        "external-disable",
        "external-regenerate",
        "break-glass",
    ],
)
async def test_sixty_wrong_answers_sent_together_get_five_checked(
    client: AsyncClient, db_session: AsyncSession, site: str
) -> None:
    send = await _wrong_answer_site(client, db_session, site)
    app.dependency_overrides[get_db] = _own_sessions
    # Ten side by side, twice the limit. All sixty at once, in two xdist
    # workers, were more connections than the test database takes.
    places = asyncio.Semaphore(10)

    async def send_in_turn() -> Any:
        async with places:
            return await send()

    answers = await asyncio.gather(*(send_in_turn() for _ in range(60)))

    statuses = [a.status_code for a in answers]
    # 503 is a refusal as well: on a loaded machine a request may not reach Redis
    # in time, and is then turned away without its answer being checked.
    checked = [s for s in statuses if s not in (429, 503)]
    assert len(checked) == 5, statuses
    assert set(checked) <= {400, 401, 403}, statuses


@pytest.mark.parametrize(
    "site", ["step-up", "external-step-up", "change-password", "delete", "regenerate"]
)
async def test_ten_right_answers_sent_together_all_pass(
    client: AsyncClient, db_session: AsyncSession, site: str
) -> None:
    """A page that sends several confirmed requests at once is not refused."""
    mint = "/api/v1/api-tokens"
    if site == "external-step-up":
        user, headers, secret = await _external(db_session)
        url, body, ok = mint, {"name": "t", "stepup_totp_code": pyotp.TOTP(secret).now()}, 201
    else:
        user, headers = await _user(db_session)
        if site == "step-up":
            url, body, ok = mint, {"name": "t", "stepup_password": _PW}, 201
        elif site == "change-password":
            url, body, ok = _CHANGE, {"current_password": _PW, "new_password": "x"}, 400
        elif site == "delete":
            url = f"/api/v1/appliance/appliances/{uuid.uuid4()}/permanent-delete"
            body, ok = {"password": _PW}, 404
        else:
            secret = generate_secret()
            user.totp_enabled = True
            user.totp_secret_encrypted = encrypt_secret(secret)
            await db_session.commit()
            url = "/api/v1/auth/mfa/recovery-codes/regenerate"
            body, ok = {"password": _PW, "code": pyotp.TOTP(secret).now()}, 200
    app.dependency_overrides[get_db] = _own_sessions

    answers = await asyncio.gather(
        *(client.post(url, headers=headers, json=body) for _ in range(10))
    )

    assert [a.status_code for a in answers] == [ok] * 10, [a.text for a in answers]
    redis = throttle.make_async_redis(throttle.settings.redis_url)
    try:
        keys = throttle._stepup_key(user.id), throttle._stepup_pending_key(user.id)
        assert await redis.exists(*keys) == 0
    finally:
        await redis.aclose()


async def test_a_request_with_no_answer_spends_nothing(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, headers = await _user(db_session)
    url = "/api/v1/api-tokens"

    for _ in range(8):
        r = await client.post(url, headers=headers, json={"name": "t"})
        assert r.status_code == 403 and r.headers["X-Stepup-Required"] == "true", r.text
    r = await client.post(url, headers=headers, json={"name": "t", "stepup_password": _PW})
    assert r.status_code == 201, r.text


async def test_a_check_cut_off_before_its_answer_stays_counted(
    db_session: AsyncSession,
) -> None:
    from app.api.stepup import stepup_attempt  # noqa: PLC0415

    user, _ = await _user(db_session)
    inside = asyncio.Event()

    async def _check() -> None:
        async with stepup_attempt(user):
            inside.set()
            await asyncio.sleep(30)

    task = asyncio.create_task(_check())
    await inside.wait()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task

    redis = throttle.make_async_redis(throttle.settings.redis_url)
    try:
        assert int(await redis.get(throttle._stepup_key(user.id))) == 1
        assert await redis.zcard(throttle._stepup_pending_key(user.id)) == 0
    finally:
        await redis.aclose()


async def test_only_a_few_requests_wait_for_checks_that_stall(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A waiting request keeps a database connection, so once the checks ahead
    stop finishing, only a few wait and the rest are told to come back."""
    monkeypatch.setattr(throttle, "_STEPUP_CLAIM_WAIT_SECONDS", 4.0)
    monkeypatch.setattr(throttle, "_STEPUP_STALL_MS", 100, raising=False)
    monkeypatch.setattr(throttle, "_STEPUP_STALLED_WAITERS_MAX", 2, raising=False)
    user, headers = await _user(db_session)
    held = [await throttle.claim_stepup_attempt(user.id) for _ in range(5)]
    assert all(held)
    await asyncio.sleep(0.2)
    app.dependency_overrides[get_db] = _own_sessions
    loop = asyncio.get_running_loop()
    started = loop.time()
    waited: list[float] = []

    async def _send() -> None:
        r = await client.post(_CHANGE, headers=headers, json=_WRONG_CHANGE)
        assert r.status_code == 503 and r.headers["Retry-After"] == "5", r.text
        waited.append(loop.time() - started)

    await asyncio.gather(*(_send() for _ in range(6)))

    assert len([t for t in waited if t < 3.0]) == 4, waited
    assert getattr(throttle, "_stepup_stalled_waiters", 0) == 0


# ── nothing else checks a password ────────────────────────────────────

_APP = Path(__file__).resolve().parents[1] / "app"


def _callers(name: str) -> set[str]:
    """``file::function`` for every use of ``name`` under ``app``, by call,
    reference or alias. Imports under the same name are not uses."""
    found: set[str] = set()

    def _walk(node: ast.AST, path: str, function: str) -> None:
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            function = node.name
        if (
            (isinstance(node, ast.Name) and node.id == name)
            or (isinstance(node, ast.Attribute) and node.attr == name)
            or (isinstance(node, ast.alias) and node.name == name and node.asname)
        ):
            found.add(f"{path}::{function}")
        for child in ast.iter_child_nodes(node):
            _walk(child, path, function)

    for source in _APP.rglob("*.py"):
        tree = ast.parse(source.read_text(encoding="utf-8"))
        _walk(tree, source.relative_to(_APP).as_posix(), "<module>")
    return found


def test_verify_password_has_no_other_callers() -> None:
    """A new in-session check goes through ``require_local_password`` or
    ``require_operator_stepup``, which hold the limit and the audit rule."""
    assert _callers("verify_password") == {
        "core/security.py::burn_password_check",
        "api/v1/auth/router.py::login",
        "services/reauth.py::local_password_matches",
        "services/reauth.py::reverify_operator",
        "services/reauth.py::reverify_for_mfa_enrolment",
    }


def test_the_password_helper_is_only_used_behind_the_limit() -> None:
    """The last test below holds the callers of ``_wrong_mfa_answer`` to a claim."""
    assert _callers("local_password_matches") == {
        "api/stepup.py::require_local_password",
        "api/v1/auth/router.py::_wrong_mfa_answer",
    }
    assert _callers("_wrong_mfa_answer") == {
        "api/v1/auth/router.py::mfa_disable",
        "api/v1/auth/router.py::mfa_regenerate_recovery_codes",
    }


def test_every_check_of_an_answer_goes_through_the_claim() -> None:
    """Only the gate for a request with no answer reads the budget without
    claiming from it, and every function that judges an answer claims."""

    assert _callers("stepup_password_blocked") == {"api/stepup.py::refuse_if_stepup_blocked"}
    assert _callers("refuse_if_stepup_blocked") == {
        "api/stepup.py::stepup_attempt",
        "api/v1/auth/router.py::_refuse_if_stepup_blocked",
    }
    assert _callers("_refuse_if_stepup_blocked") == {"api/v1/auth/router.py::mfa_enroll_reauth"}
    assert _callers("claim_stepup_attempt") == {"api/stepup.py::stepup_attempt"}
    assert _callers("verify_totp") == {
        "api/v1/auth/router.py::login_mfa",  # sign-in, its own budget
        "api/v1/auth/router.py::mfa_enroll_verify",
        "api/v1/auth/router.py::_wrong_mfa_answer",
        "services/reauth.py::_totp_ok",
    }
    judges = ("reverify_operator", "verify_enrol_stepup", "_wrong_mfa_answer", "verify_totp")
    checked: set[str] = set()
    for source in (_APP / "api").rglob("*.py"):
        for node in ast.walk(ast.parse(source.read_text(encoding="utf-8"))):
            if not isinstance(node, ast.AsyncFunctionDef) or node.name == "login_mfa":
                continue
            body = ast.unparse(node)
            if any(f"{name}(" in body for name in judges):
                checked.add(node.name)
                assert "stepup_attempt(" in body or "_mfa_attempt(" in body, node.name
    assert len(checked) >= 6, checked
