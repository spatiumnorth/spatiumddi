"""A Redis that accepts the connection and does not answer counts as down
(#7547, #7591).

The servers here are real TCP servers on 127.0.0.1. Every call is wrapped in
``_ends``, so code with no limit on the answer fails the test instead of
hanging it.
"""

from __future__ import annotations

import ast
import asyncio
import time
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import pytest
import pytest_asyncio
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

import app.core.agent_wake as wake
import app.core.auth_throttle as throttle
import app.core.mfa_enrol_proof as proof
import app.services.nettools.throttle as nettools
from app.config import settings
from app.core import redis_client
from app.core.auth import saml
from app.core.security import hash_password
from app.db import get_db
from app.main import app
from app.models.auth import User
from app.models.dns import DNSServerGroup

_PW = "Silent-redis-pw-1!"
_LOGIN = "/api/v1/auth/login"


async def _ends(what: Awaitable[Any], within: float = 12.0) -> Any:
    return await asyncio.wait_for(what, within)


# ── Servers ──────────────────────────────────────────────────────────────────


@asynccontextmanager
async def _serve(
    handle: Callable[[asyncio.StreamReader, asyncio.StreamWriter], Awaitable[None]],
) -> AsyncIterator[int]:
    writers: list[asyncio.StreamWriter] = []

    async def _handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        writers.append(writer)
        try:
            await handle(reader, writer)
        except (ConnectionError, asyncio.IncompleteReadError):
            pass

    server = await asyncio.start_server(_handle, "127.0.0.1", 0)
    try:
        yield server.sockets[0].getsockname()[1]
    finally:
        server.close()
        for writer in writers:
            writer.close()


async def _never_answer(reader: asyncio.StreamReader, _writer: asyncio.StreamWriter) -> None:
    while await reader.read(4096):
        pass


def _impatient(monkeypatch: pytest.MonkeyPatch, url: str) -> None:
    """Point the app at ``url`` with the limits it ships, not the longer ones
    ``conftest`` gives a loaded runner."""
    monkeypatch.setattr(settings, "redis_url", url)
    for module in (throttle, nettools):
        monkeypatch.setattr(module, "make_async_redis", redis_client.make_async_redis)
    monkeypatch.setattr(
        throttle, "OPERATION_TIMEOUT_SECONDS", redis_client.OPERATION_TIMEOUT_SECONDS
    )


@pytest_asyncio.fixture
async def silent_redis(monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[None]:
    async with _serve(_never_answer) as port:
        # With a password, as shipped installs have: the handshake waits too.
        _impatient(monkeypatch, f"redis://:secret@127.0.0.1:{port}/0")
        yield


# ── Sign-in ──────────────────────────────────────────────────────────────────


async def _user(db: AsyncSession) -> str:
    name = f"silent-{uuid.uuid4().hex[:8]}"
    db.add(
        User(
            username=name,
            email=f"{name}@example.test",
            display_name=name,
            hashed_password=hash_password(_PW),
            auth_source="local",
            force_password_change=False,
        )
    )
    await db.commit()
    return name


@pytest.mark.asyncio
async def test_sign_in_answers_while_redis_is_silent(
    client: AsyncClient, db_session: AsyncSession, silent_redis: None
) -> None:
    name = await _user(db_session)

    started = time.monotonic()
    right = await _ends(client.post(_LOGIN, json={"username": name, "password": _PW}), 20)
    took = time.monotonic() - started
    print(f"sign-in against a silent Redis: {took:.1f} s")

    assert right.status_code == 200, right.text
    assert right.json()["access_token"]
    assert took < 8
    wrong = await _ends(client.post(_LOGIN, json={"username": name, "password": "no"}), 20)
    assert wrong.status_code == 401


@pytest.mark.asyncio
async def test_each_throttle_keeps_its_choice_while_redis_is_silent(silent_redis: None) -> None:
    # Let through, as when Redis is down.
    assert await _ends(throttle.login_rate_limited("192.0.2.7")) is False
    claim = await _ends(throttle.claim_login_attempt("someone"))
    assert claim.allowed and claim.unanswered is None  # nothing was sent
    await _ends(throttle.refund_login_attempt("someone", claim))
    await _ends(throttle.clear_login_throttle("someone"))
    assert await _ends(throttle.mfa_challenge_consume("jti")) is True
    assert await _ends(throttle.mfa_challenge_spent("jti")) is False
    assert await _ends(throttle.record_mfa_challenge_failure("jti")) is False
    assert await _ends(throttle.e911_lookup_log_rate_limited("t", 1)) is False
    assert await _ends(nettools.consume_budget("u", "default")) is False
    assertion = saml.SAMLConsumeResult.__new__(saml.SAMLConsumeResult)
    object.__setattr__(assertion, "assertion_id", "id-1")
    object.__setattr__(assertion, "not_on_or_after", None)
    object.__setattr__(assertion, "replay_window_seconds", lambda: 60)
    assert await _ends(saml.claim_assertion(assertion)) is True
    # Refuse, as when Redis is down.
    assert await _ends(throttle.e911_self_query_rate_limited("192.0.2.7")) is True
    with pytest.raises(throttle.StepupThrottleUnavailable):
        await _ends(throttle.stepup_password_blocked("u"))
    with pytest.raises(throttle.StepupThrottleUnavailable):
        await _ends(throttle.claim_stepup_attempt("u"))
    for call in (
        proof.claim_flow("flow"),
        proof.grant_proof("u", "s"),
        proof.consume_proof("u", "s"),
    ):
        with pytest.raises(proof.ProofUnavailable):
            await _ends(call)


@pytest.mark.asyncio
async def test_wake_publish_and_metrics_end_while_redis_is_silent(silent_redis: None) -> None:
    await _ends(wake.publish_wake(wake.HOSTCONFIG_ALL))
    assert (await _ends(wake.get_wake_metrics()))["available"] is False

    async def _subscribe() -> None:
        async with wake.wake_subscription([wake.HOSTCONFIG_ALL]) as sub:
            assert sub.degraded

    await _ends(_subscribe())


@pytest.mark.asyncio
async def test_the_redis_page_answers_while_redis_is_silent(
    client: AsyncClient, db_session: AsyncSession, silent_redis: None
) -> None:
    from app.core.security import create_access_token

    admin = User(
        username=f"admin-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.test",
        display_name="a",
        hashed_password=hash_password(_PW),
        auth_source="local",
        is_superadmin=True,
        force_password_change=False,
    )
    db_session.add(admin)
    await db_session.commit()
    headers = {"Authorization": f"Bearer {create_access_token(str(admin.id))}"}
    for part in ("overview", "keyspace", "wake-bus"):
        res = await _ends(client.get(f"/api/v1/admin/redis/{part}", headers=headers))
        assert res.status_code == 200, res.text
        assert res.json()["available"] is False


# ── Sentinel: the master is silent, and its client retries ──────────────────


def _resp(value: Any) -> bytes:
    if isinstance(value, list):
        return f"*{len(value)}\r\n".encode() + b"".join(_resp(v) for v in value)
    raw = str(value).encode()
    return f"${len(raw)}\r\n".encode() + raw + b"\r\n"


def _sentinel_naming(port: int) -> Callable[..., Awaitable[None]]:
    master = ["name", "mymaster", "ip", "127.0.0.1", "port", port]
    master += ["flags", "master", "num-other-sentinels", 0]

    async def _handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        while data := await reader.read(4096):
            if b"MASTERS" in data.upper():
                writer.write(_resp([master]))
            else:
                writer.write(b"+OK\r\n" * data.count(b"*"))
            await writer.drain()

    return _handle


@pytest.mark.asyncio
async def test_a_silent_master_behind_sentinel_is_given_up_on(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async with _serve(_never_answer) as master, _serve(_sentinel_naming(master)) as port:
        _impatient(monkeypatch, f"sentinel://127.0.0.1:{port}/0")
        for call in (
            throttle.claim_login_attempt("someone"),
            wake.publish_wake(wake.HOSTCONFIG_ALL),
        ):
            started = time.monotonic()
            await _ends(call)
            assert time.monotonic() - started < redis_client.OPERATION_TIMEOUT_SECONDS + 1


# ── A claim that Redis counted and did not answer ───────────────────────────


def _withholding(mark: bytes) -> Callable[..., Awaitable[None]]:
    """A relay to the real Redis that passes every command on, and keeps back
    the replies of a connection once it has sent a script holding ``mark``."""
    real = redis_client.urlparse(settings.redis_url)

    async def _handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        up_reader, up_writer = await asyncio.open_connection(real.hostname, real.port or 6379)
        held = False

        async def _up() -> None:
            nonlocal held
            while data := await reader.read(65536):
                held = held or mark in data
                up_writer.write(data)
                await up_writer.drain()

        async def _down() -> None:
            while data := await up_reader.read(65536):
                if not held:
                    writer.write(data)
                    await writer.drain()

        down = asyncio.create_task(_down())
        try:
            await _up()
        finally:
            down.cancel()
            up_writer.close()

    return _handle


async def _counted(key: str) -> int:
    r = redis_client.make_async_redis(_REAL_URL)
    try:
        return int(await r.get(key) or 0)
    finally:
        await r.aclose()


_REAL_URL = settings.redis_url


@pytest.mark.asyncio
async def test_a_right_password_gives_back_a_claim_that_was_not_answered(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    name = await _user(db_session)
    user_key, _ = throttle._login_fail_keys(name)
    async with _serve(_withholding(b"local mu")) as port:
        _impatient(monkeypatch, f"redis://127.0.0.1:{port}/0")

        wrong = await _ends(client.post(_LOGIN, json={"username": name, "password": "no"}), 20)
        assert wrong.status_code == 401
        assert await _counted(user_key) == 1  # a wrong one stays counted

        right = await _ends(client.post(_LOGIN, json={"username": name, "password": _PW}), 20)
        assert right.status_code == 200, right.text
        assert await _counted(user_key) == 1  # its own attempt came back, no other


@pytest.mark.asyncio
async def test_an_unanswered_stepup_claim_is_withdrawn(monkeypatch: pytest.MonkeyPatch) -> None:
    user_id = uuid.uuid4()
    async with _serve(_withholding(b"ZREMRANGEBYSCORE")) as port:
        _impatient(monkeypatch, f"redis://127.0.0.1:{port}/0")
        with pytest.raises(throttle.StepupThrottleUnavailable):
            await _ends(throttle.claim_stepup_attempt(user_id))
    r = redis_client.make_async_redis(_REAL_URL)
    try:
        assert await r.zcard(throttle._stepup_pending_key(user_id)) == 0
        assert await r.get(throttle._stepup_key(user_id)) is None
    finally:
        await r.aclose()


# ── The long-poll still waits ────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_a_wake_arrives_after_a_quiet_longer_than_the_limits() -> None:
    channel = wake.dns_group_channel(uuid.uuid4())
    quiet = redis_client.OPERATION_TIMEOUT_SECONDS + 1
    async with wake.wake_subscription([channel]) as sub:
        assert not sub.degraded
        waiting = asyncio.create_task(sub.wait(quiet + 10))
        await asyncio.sleep(quiet)
        assert not waiting.done()
        await wake.publish_wake(channel)
        assert await _ends(waiting) == wake.WakeResult.WAKE


# ── DNS changes keep no database session ─────────────────────────────────────


@pytest.mark.asyncio
async def test_forty_new_zones_give_their_database_sessions_back(
    client: AsyncClient, db_session: AsyncSession, silent_redis: None
) -> None:
    from app.core.security import create_access_token
    from tests.conftest import _test_engine

    admin = User(
        username=f"admin-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.test",
        display_name="a",
        hashed_password=hash_password(_PW),
        auth_source="local",
        is_superadmin=True,
        force_password_change=False,
    )
    group = DNSServerGroup(name=f"g-{uuid.uuid4().hex[:8]}")
    db_session.add_all([admin, group])
    await db_session.commit()
    headers = {"Authorization": f"Bearer {create_access_token(str(admin.id))}"}
    url = f"/api/v1/dns/groups/{group.id}/zones"

    # A pool of its own, as the app's is: a request that never ends keeps one.
    engine = create_async_engine(_test_engine.url, pool_size=10, max_overflow=0, pool_timeout=5)
    sessions = async_sessionmaker(engine, expire_on_commit=False)

    async def _own_session() -> AsyncIterator[AsyncSession]:
        async with sessions() as session:
            yield session

    app.dependency_overrides[get_db] = _own_session
    gate = asyncio.Semaphore(8)

    async def _create(n: int) -> int:
        async with gate:
            res = await client.post(url, json={"name": f"z{n}.silent.example."}, headers=headers)
            return res.status_code

    try:
        codes = await _ends(asyncio.gather(*(_create(n) for n in range(40))), 60)
        assert codes == [201] * 40
        assert engine.pool.checkedout() == 0
    finally:
        await engine.dispose()


# ── No request waits on a client without a limit ─────────────────────────────

# (file under app/, function) -> why this client may have no ``socket_timeout``.
_NO_ANSWER_LIMIT = {
    ("core/agent_wake.py", "wake_subscription"): "waits for a message; subscribing is limited",
    ("core/task_lock.py", "wrapper"): "worker",
    ("core/task_attempts.py", "count_delivery"): "worker",
    ("tasks/agent_bundles.py", "*"): "worker",
    ("tasks/heartbeat.py", "*"): "worker",
    ("tasks/ddi_mirror_sync.py", "*"): "worker",
    ("services/upgrades/redis_master.py", "_record_client"): "upgrade run, not a request",
    ("core/redis_client.py", "*"): "the factory itself",
    ("services/appliance/redis_handoff.py", "_redis_at"): "it is in **_TIMEOUTS",
}
_FACTORIES = {"make_async_redis", "make_sync_redis", "shared_async_redis", "from_url", "Redis"}


def _clients_without_limit(source: str) -> list[tuple[str, int]]:
    found: list[tuple[str, int]] = []

    def _visit(node: ast.AST, function: str) -> None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            function = node.name
        if isinstance(node, ast.Call):
            target = node.func
            name = owner = ""
            if isinstance(target, ast.Name):
                name = target.id
            elif isinstance(target, ast.Attribute):
                name = target.attr
                owner = ast.unparse(target.value)
            # ``from_url`` / ``Redis`` only on a redis module.
            ours = name in _FACTORIES and (
                name not in {"from_url", "Redis"} or "redis" in owner.lower()
            )
            if ours and not any(k.arg == "socket_timeout" for k in node.keywords):
                found.append((function, node.lineno))
        for child in ast.iter_child_nodes(node):
            _visit(child, function)

    _visit(ast.parse(source), "<module>")
    return found


def test_every_client_a_request_waits_on_limits_the_answer() -> None:
    root = Path(__file__).resolve().parents[1] / "app"
    bare: list[str] = []
    for path in sorted(root.rglob("*.py")):
        rel = path.relative_to(root).as_posix()
        for function, line in _clients_without_limit(path.read_text()):
            if (rel, function) not in _NO_ANSWER_LIMIT and (rel, "*") not in _NO_ANSWER_LIMIT:
                bare.append(f"app/{rel}:{line} in {function}")
    assert not bare, (
        "a Redis client with no socket_timeout waits for ever on a Redis that accepts and "
        "does not answer. Pass socket_timeout=ANSWER_TIMEOUT_SECONDS: " + ", ".join(bare)
    )


def test_the_guard_sees_a_client_without_a_limit() -> None:
    source = "async def handler():\n    r = make_async_redis(url, socket_connect_timeout=2)\n"
    assert _clients_without_limit(source) == [("handler", 2)]
