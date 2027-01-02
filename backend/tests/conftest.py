"""Pytest fixtures for integration tests.

Tests run against a real PostgreSQL instance (not mocks) to catch
ORM/query issues early. Set TEST_DATABASE_URL in the environment or
docker-compose.test.yml.

Parallel execution via ``pytest -n auto`` (pytest-xdist) is supported:
each xdist worker carves its own throwaway database off the same Postgres
instance — ``spatiumddi_test_gw0``, ``spatiumddi_test_gw1``, … — so the
session-scoped ``DROP SCHEMA`` + per-test ``TRUNCATE`` can't step on
another worker's data. The non-xdist case (``pytest`` with no ``-n``)
falls through to the unsuffixed base database name, matching pre-xdist
behaviour exactly.
"""

import os
import uuid
from collections.abc import AsyncGenerator, Iterator
from urllib.parse import urlsplit, urlunsplit

# IMPORTANT: the per-worker DATABASE_URL override below MUST run before any
# ``app.*`` import — ``app.config.settings`` reads ``DATABASE_URL`` from the
# environment at module-load time, and ``app.db.task_session()`` (used by
# Celery-task tests like the lease-cleanup + reservation-sweep + soft-delete
# purge sweeps) builds throwaway engines against ``settings.database_url``.
# Without this override, those tasks would query the base ``spatiumddi_test``
# database while the test fixtures wrote into ``spatiumddi_test_gw<N>``, and
# the sweeps would find an empty table and the tests would fail.


def _worker_id() -> str:
    """Return the pytest-xdist worker id, or '' when running single-process.

    xdist exposes ``PYTEST_XDIST_WORKER`` per worker process (``gw0``,
    ``gw1``, …); the controller process never sees it. Empty string means
    fall back to the base database name so plain ``pytest`` keeps working.
    """
    return os.getenv("PYTEST_XDIST_WORKER", "")


def _per_worker_url(base_url: str, worker: str) -> str:
    """Append the worker suffix to the database name segment of ``base_url``.

    ``postgresql+asyncpg://u:p@host/spatiumddi_test`` →
    ``postgresql+asyncpg://u:p@host/spatiumddi_test_gw0``.
    """
    if not worker:
        return base_url
    split = urlsplit(base_url)
    new_path = f"{split.path}_{worker}"
    return urlunsplit(split._replace(path=new_path))


def _maintenance_url(base_url: str) -> str:
    """URL for the ``postgres`` maintenance DB — used to CREATE / DROP per-worker DBs.

    ``CREATE DATABASE`` can't run inside the target database, so we
    connect to ``postgres`` (the default maintenance DB present on every
    PG cluster) to issue it.
    """
    split = urlsplit(base_url)
    # asyncpg doesn't understand the SQLAlchemy '+asyncpg' driver suffix —
    # strip it for the raw connection.
    scheme = split.scheme.replace("postgresql+asyncpg", "postgresql")
    return urlunsplit(split._replace(scheme=scheme, path="/postgres"))


def _extract_dbname(url: str) -> str:
    return urlsplit(url).path.lstrip("/")


_BASE_TEST_DATABASE_URL = os.getenv(
    "TEST_DATABASE_URL",
    "postgresql+asyncpg://spatiumddi:changeme@localhost:5432/spatiumddi_test",
)
_WORKER = _worker_id()
_TEST_DATABASE_URL = _per_worker_url(_BASE_TEST_DATABASE_URL, _WORKER)

# Force the app's own ``DATABASE_URL`` to point at the per-worker test DB
# *before* the first ``app.*`` import below, so module-level engines (and
# Celery ``task_session`` engines built later) land in the right database.
# In single-process mode this is a no-op rewrite to the same URL CI already
# set; in xdist mode it swaps to the worker-suffixed name.
os.environ["DATABASE_URL"] = _TEST_DATABASE_URL

# Tests boot on whatever SECRET_KEY the environment has, the .env.example
# placeholder included, which the app otherwise refuses (#1222). setdefault,
# so an explicit ALLOW_INSECURE_SECRET_KEY=false still wins.
os.environ.setdefault("ALLOW_INSECURE_SECRET_KEY", "true")

import asyncpg  # noqa: E402  — must follow the DATABASE_URL override above
import pytest  # noqa: E402
import pytest_asyncio  # noqa: E402
from httpx import ASGITransport, AsyncClient  # noqa: E402
from sqlalchemy import text  # noqa: E402
from sqlalchemy.ext.asyncio import (  # noqa: E402
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.pool import NullPool  # noqa: E402

import app.core.security as _security  # noqa: E402
from app.db import get_db  # noqa: E402
from app.main import app  # noqa: E402

# Test fixtures mint access tokens with no session row; production refuses
# those (#1222). test_secret_key_hardening.py turns this back off to prove it.
_security.ACCEPT_ACCESS_TOKENS_WITHOUT_SESSION = True
from app.models.base import Base  # noqa: E402
from tests._db_reset import empty_database, stop_autovacuum  # noqa: E402

# NullPool: open a fresh asyncpg connection on every checkout and drop it on
# release. The default QueuePool keeps connections bound to the loop they
# were opened on, which collides with pytest-asyncio's per-test loops and
# produces "another operation in progress" / "attached to a different loop"
# errors. This is the cheap, safe fix; tests are I/O-bound on Postgres
# anyway so pool reuse buys nothing here.
_test_engine = create_async_engine(_TEST_DATABASE_URL, echo=False, poolclass=NullPool)
_TestSessionLocal = async_sessionmaker(_test_engine, class_=AsyncSession, expire_on_commit=False)


async def _ensure_worker_database() -> None:
    """Create the per-worker test database if it doesn't already exist.

    No-op when not running under xdist (worker id empty) — the base DB
    is provisioned by CI / docker-compose for the single-process case.
    Idempotent: subsequent test runs reuse the existing per-worker DB
    and the session-scoped schema fixture wipes it clean.
    """
    if not _WORKER:
        return
    dbname = _extract_dbname(_TEST_DATABASE_URL)
    conn = await asyncpg.connect(_maintenance_url(_BASE_TEST_DATABASE_URL))
    try:
        exists = await conn.fetchval("SELECT 1 FROM pg_database WHERE datname = $1", dbname)
        if not exists:
            # asyncpg can't parameterise identifiers; the worker id pattern
            # is r"gw\d+" so injection isn't reachable here.
            await conn.execute(f'CREATE DATABASE "{dbname}"')
    finally:
        await conn.close()


@pytest_asyncio.fixture(scope="session", autouse=True)
async def create_test_schema() -> AsyncGenerator[None, None]:
    await _ensure_worker_database()
    # Tear down any prior schema with CASCADE so circular FKs don't block the
    # drop (dns_record ↔ ip_address has a cycle that Base.metadata.drop_all
    # can't untangle). Easiest is to nuke the public schema wholesale.
    async with _test_engine.begin() as conn:
        await conn.execute(text("DROP SCHEMA public CASCADE"))
        await conn.execute(text("CREATE SCHEMA public"))
        await conn.run_sync(Base.metadata.create_all)
        await stop_autovacuum(conn)
    yield
    # No session-teardown drop. The setup above already wipes any prior
    # schema, so a teardown ``DROP SCHEMA … CASCADE`` is purely cosmetic —
    # and as the schema grew it became a liability: all xdist workers finish
    # ~together, so their simultaneous CASCADE drops (one AccessExclusiveLock
    # per table/index/FK/sequence) exhausted the shared lock table on the CI
    # Postgres ("out of shared memory / increase max_locks_per_transaction").
    # CI DBs are ephemeral; local runs are cleaned by the next run's setup.


@pytest_asyncio.fixture(autouse=True)
async def _reset_global_caches() -> AsyncGenerator[None, None]:
    """Reset the process-global short-TTL caches around every test.

    System maintenance mode (``app.core.maintenance_mode``), feature-
    module enablement (``app.services.feature_modules``), the effective
    TLD registry and the cluster-DNS probe verdict are all cached at
    module level, keyed on a monotonic clock — NOT on the per-test DB. So
    a test that flips maintenance mode on, or a feature module off, leaks
    that state into later tests on the same xdist worker for up to the
    cache TTL, regardless of the per-test TRUNCATE. That surfaced as flaky
    503 / 404s once the suite was sharded across workers (#435): e.g. a
    leaked maintenance-on cache 503'd an unrelated multicast POST whose
    flush-but-not-committed superadmin the middleware's bypass session
    couldn't see. Individual suites used to opt in to a local reset
    fixture; doing it globally fixes the whole class.
    """
    from app.api import health
    from app.core import maintenance_mode, session_idle
    from app.services import feature_modules
    from app.services.appliance import cluster_health
    from app.services.dns import tld_registry

    maintenance_mode.invalidate_cache()
    feature_modules.invalidate_cache()
    # #2143 — the /summary snapshot is cached for a few seconds per access shape.
    from app.services import platform_summary

    platform_summary.invalidate_cache()
    # #986 — the effective TLD registry is cached the same way, so a test
    # that stores a snapshot would keep classifying later tests' zones
    # against it after the per-test TRUNCATE removed the row.
    tld_registry.invalidate_effective_cache()
    # #985 — the CoreDNS resolve probe is memoized so the 2 s dashboard
    # stream does not hammer cluster DNS. Keyed on a monotonic clock, so a
    # stubbed verdict outlives the per-test TRUNCATE and would answer for
    # unrelated tests.
    cluster_health.invalidate_probe_cache()
    # GHSA-c58p-8cq9-g3gm — /health/platform caches its Celery worker ping.
    health.invalidate_worker_ping_cache()
    # #2777: /health/ready remembers whether this process has been ready
    # at its own head; a test that got there would carry it into every
    # later test on the same worker, and a newer schema the test expects
    # refused would pass instead.
    health.reset_schema_readiness()
    # The idle-session timeout is cached the same way.
    session_idle.invalidate_cache()
    # #2782 — "nothing to deliver to" is cached per process on a monotonic
    # clock, so a test that ran with no subscription / target would keep the
    # next test's after-commit publish and forward from running.
    from app.services import audit_forward, event_publisher, log_stream_forward

    # #5022 — the operator icon overrides are held in process memory; the
    # per-test TRUNCATE would leave a test's mapping behind for the next one.
    from app.services import icons as icon_svc

    icon_svc.reset_overrides()
    event_publisher.subscriptions_cache.invalidate()
    audit_forward.targets_cache.invalidate()
    # #4545 — the log-stream forwarder keeps its target list, queues and
    # background tasks per process.
    log_stream_forward.reset()
    # #3015 — the api-shutdown flag is process-global: a test that sets it
    # (or runs a lifespan to its end) would make every later long-poll on
    # the same worker answer at once.
    from app.core import shutdown

    shutdown.reset()
    yield
    shutdown.reset()
    icon_svc.reset_overrides()
    event_publisher.subscriptions_cache.invalidate()
    audit_forward.targets_cache.invalidate()
    log_stream_forward.reset()
    maintenance_mode.invalidate_cache()
    session_idle.invalidate_cache()
    feature_modules.invalidate_cache()
    tld_registry.invalidate_effective_cache()
    cluster_health.invalidate_probe_cache()
    health.invalidate_worker_ping_cache()
    health.reset_schema_readiness()


@pytest.fixture(autouse=True)
def _audit_lock_order_guard() -> Iterator[None]:
    """#3503 — fail a test whose request wrote a ``dns_zone`` row after its
    transaction took the audit-chain lock: that order deadlocks against a
    concurrent record create on the same zone (#3389). See
    ``tests/_audit_lock_order_guard.py``."""
    from tests import _audit_lock_order_guard as guard

    guard.install()
    guard.violations.clear()
    yield
    found = list(guard.violations)
    guard.violations.clear()
    if found:
        pytest.fail(
            "zone row written after the audit-chain lock (#3503):\n" + "\n".join(found),
            pytrace=False,
        )


@pytest.fixture(autouse=True)
def _row_lock_order_guard() -> Iterator[None]:
    """#3617 — fail a test whose transaction took ``dns_zone`` rows out of id
    order, or a ``dhcp_lease`` row after an ``ip_address`` row: both orders
    deadlock against the lease path's writers. See
    ``app/services/lock_order.py`` and ``tests/_row_lock_order_guard.py``."""
    from tests import _row_lock_order_guard as guard

    guard.install()
    guard.violations.clear()
    yield
    found = list(guard.violations)
    guard.violations.clear()
    if found:
        pytest.fail(
            "rows locked out of the lease → mirror → zone order (#3617):\n" + "\n".join(found),
            pytrace=False,
        )


@pytest.fixture(autouse=True)
def _no_bundle_render_enqueue() -> Iterator[None]:
    """#1111 — DNS writes mark agent bundles dirty and, after commit, publish
    a render request to the Celery broker. The suite has no broker, so the
    publish would fail (harmlessly, but on a thread, per DNS write). Tests of
    the enqueue path monkeypatch the publisher itself."""
    from app.config import settings as _settings

    before = _settings.dns_agent_bundle_enqueue_renders
    before_dhcp = _settings.dhcp_agent_bundle_enqueue_renders
    before_grace = _settings.dhcp_agent_bundle_inline_grace_seconds
    _settings.dns_agent_bundle_enqueue_renders = False
    _settings.dhcp_agent_bundle_enqueue_renders = False
    # No worker in the suite: a DHCP poll builds inline at once, as before.
    _settings.dhcp_agent_bundle_inline_grace_seconds = 0
    try:
        yield
    finally:
        _settings.dhcp_agent_bundle_inline_grace_seconds = before_grace
        _settings.dns_agent_bundle_enqueue_renders = before
        _settings.dhcp_agent_bundle_enqueue_renders = before_dhcp


@pytest.fixture(autouse=True)
def _no_port_43(monkeypatch: pytest.MonkeyPatch) -> None:
    """#6190 — a domain refresh can fall back to port-43 WHOIS. No test may
    query a real registry, so names do not resolve unless a test says where to."""
    from app.services import whois

    async def _nowhere(_host: str) -> list[str]:
        return []

    monkeypatch.setattr(whois, "_resolve", _nowhere)
    whois.reset_caches()


@pytest.fixture(autouse=True)
def _all_feature_modules_enabled() -> Iterator[None]:
    """Treat every catalog module as default-ENABLED for the suite.

    Which modules ship on is a product decision, revised in #1069 from 37
    of 53 to 14. The test suite must not encode it: a test DB is built by
    ``create_all`` and so carries no ``feature_module`` rows at all, which
    means every module-gated router would answer 404 for whichever set
    happened to be off that release — and the next revision would be
    another sweep through two dozen test files adding enable fixtures.

    So the catalog's DEFAULTS are patched, not the table. A DB row still
    wins over the default, so the tests that deliberately exercise the
    gate keep working unchanged, in both directions:

        db.add(FeatureModule(id="governance.approvals", enabled=False))

    is still a disabled module here. A test that wants a module off must
    say so with a row like that rather than leaning on the shipped
    default — leaning on it is what made the default invisible.

    The shipped values themselves are pinned by
    ``test_feature_module_defaults.py``, which reads the catalog source
    rather than importing it, so this patch cannot mask a wrong default.

    Deliberately does NOT take the ``monkeypatch`` fixture, though that is
    the obvious way to write it. ``monkeypatch`` is function-scoped and
    SHARED with the test, so requesting it from an autouse fixture hoists
    its creation ahead of the DB fixtures — and finalizers run in reverse,
    so it would then undo the test's own patches AFTER the session and
    connection tear down. Tests that stub ``socket.getaddrinfo`` or
    ``asyncpg.connect`` (``test_dns_axfr_helper``, ``test_fix_l5_ssrf``,
    ``test_rewrap_partial_abort``) would then error in teardown, on a
    stub that is theirs and an ordering they never asked to change.
    """
    import dataclasses

    from app.services import feature_modules as fm

    original_modules = fm.MODULES
    original_by_id = fm.MODULES_BY_ID
    patched = tuple(dataclasses.replace(m, default_enabled=True) for m in original_modules)
    fm.MODULES = patched
    # MODULES_BY_ID is derived at import, so patching only MODULES would leave
    # the two disagreeing about default_enabled: the list endpoint reads
    # MODULES, the toggle endpoint reads MODULES_BY_ID.
    fm.MODULES_BY_ID = {m.id: m for m in patched}
    try:
        yield
    finally:
        fm.MODULES = original_modules
        fm.MODULES_BY_ID = original_by_id


async def _drain_after_commit_dispatch() -> None:
    """Let this test's fire-and-forget after-commit dispatches finish, and
    release the shared dispatch engine's connections, before the TRUNCATE.

    ``event_publisher`` / ``audit_forward`` dispatch tasks (#2782) run a
    multi-statement transaction on ``dispatch_db``'s pooled engine (read a
    target table, then fall back to ``platform_settings``). A task still
    in flight when the TRUNCATE queues its ACCESS EXCLUSIVE locks holds an
    ACCESS SHARE on the first table while waiting for the second, which the
    TRUNCATE already holds: a deadlock the server resolves by killing the
    TRUNCATE (seen as a fixture-setup error in an unrelated test)."""
    import asyncio

    from app.services import after_commit_dispatch, dispatch_db

    loop = asyncio.get_running_loop()
    for _ in range(5):
        pending = [
            t for t in list(after_commit_dispatch._tasks) if not t.done() and t.get_loop() is loop
        ]
        if not pending:
            break
        await asyncio.wait(pending, timeout=30)
    engine, state_loop = dispatch_db._state.engine, dispatch_db._state.loop
    if engine is not None:
        if state_loop is loop:
            await dispatch_db.dispose()
        else:
            # Pool belongs to a finished loop; its sockets are not ours to await on.
            engine.sync_engine.dispose(close=False)
            dispatch_db._state.engine = None


@pytest_asyncio.fixture(autouse=True)
async def _isolate_db() -> AsyncGenerator[None, None]:
    """Empty every table after each test so state doesn't leak.

    ``db_session`` alone isn't enough: HTTP tests go through FastAPI
    handlers that commit via the dependency-overridden session, so
    rolling back the fixture's session doesn't undo the inserts. See
    ``tests/_db_reset.py`` for how, and why it is not a plain TRUNCATE.
    Loop-safe because NullPool gives us a fresh connection.
    """
    yield
    await _drain_after_commit_dispatch()
    await empty_database(_test_engine)


@pytest_asyncio.fixture
async def db_session() -> AsyncGenerator[AsyncSession, None]:
    async with _TestSessionLocal() as session:
        yield session
        await session.rollback()


@pytest_asyncio.fixture
async def client(db_session: AsyncSession) -> AsyncGenerator[AsyncClient, None]:
    """HTTP test client with DB dependency overridden to the test session."""

    async def override_get_db() -> AsyncGenerator[AsyncSession, None]:
        yield db_session

    app.dependency_overrides[get_db] = override_get_db
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        yield ac
    app.dependency_overrides.clear()


# A full or selective restore replays the whole schema in ONE transaction, which
# takes a lock on every relation it creates (about a thousand). The lock table
# is shared by the whole Postgres server, and under ``-n auto`` every xdist
# worker's test database lives on that one server, so two replays running at
# the same time on two workers can exhaust it ("out of shared memory", HINT:
# max_locks_per_transaction). Which tests land on which worker at the same
# moment depends on the shard's file list, so it surfaced only once a new test
# file reshuffled shard 9 (#3945). Serialise replays across workers with a file
# lock on the runner; a single replay is far under the limit.
_RESTORE_LOCK_PATH = os.path.join(
    os.environ.get("TMPDIR", "/tmp"), "spatiumddi-test-restore-replay.lock"
)


@pytest.fixture(scope="session", autouse=True)
def _patient_throttle_redis() -> Iterator[None]:
    """The login, password and tool limits give Redis 2 s to connect and to
    answer, and go on without it when that is missed. A loaded CI runner misses it now and then:
    the attempt is not counted and the test sees the wrong status. Waiting
    longer changes nothing for a Redis that answers. A test that swaps the
    client for its own still does."""
    import importlib
    from typing import Any

    with pytest.MonkeyPatch.context() as patch:
        for name in ("app.core.auth_throttle", "app.services.nettools.throttle"):
            module = importlib.import_module(name)
            make = module.make_async_redis

            def _patient(url: str, *, _make: Any = make, **kwargs: Any) -> Any:
                patient = {"socket_connect_timeout": 20, "socket_timeout": 20}
                return _make(url, **{**kwargs, **patient})

            patch.setattr(module, "make_async_redis", _patient)
        patch.setattr(
            importlib.import_module("app.core.auth_throttle"), "OPERATION_TIMEOUT_SECONDS", 30.0
        )
        yield


@pytest.fixture(scope="session", autouse=True)
def _patient_refusal_audit() -> Iterator[None]:
    """A refused agent credential is answered after 1 s even when its audit row
    is still being written. The app writes it in a session of its own; here
    every session is the test's, so on a loaded CI runner the test then used
    the session while the row was being committed. A test that sets the wait
    itself still does."""
    from app.core import denial_audit

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(denial_audit, "AGENT_REFUSAL_WRITE_WAIT_S", 60.0)
        yield


@pytest.fixture
def stepup_budget(monkeypatch: pytest.MonkeyPatch) -> list[object]:
    """Stand in for the Redis-backed step-up budget; holds the counted
    (wrong) attempts."""
    import app.api.stepup as stepup

    failures: list[object] = []

    async def _blocked(_user_id: object) -> bool:
        return False

    async def _claim(user_id: object) -> str:
        failures.append(user_id)
        return "claim"

    async def _settle(user_id: object, _claim_id: str, *, wrong: bool) -> None:
        if not wrong:
            failures.remove(user_id)

    monkeypatch.setattr(stepup, "stepup_password_blocked", _blocked)
    monkeypatch.setattr(stepup, "claim_stepup_attempt", _claim)
    monkeypatch.setattr(stepup, "settle_stepup_attempt", _settle)
    return failures


@pytest.fixture
def backup_confirmed(monkeypatch: pytest.MonkeyPatch) -> None:
    """Answer the backup routes' operator step-up, for tests of what those
    routes do once it has passed. The step-up itself is covered by
    ``test_backup_confirmation.py``."""
    import importlib

    # The package's own ``router`` attribute shadows the submodule of that name.
    router = importlib.import_module("app.api.v1.backup.router")
    targets = importlib.import_module("app.api.v1.backup.targets")

    async def _passed(*_args: object, **_kwargs: object) -> str:
        return "password"

    monkeypatch.setattr(router, "require_operator_stepup", _passed)
    monkeypatch.setattr(targets, "require_operator_stepup", _passed)


@pytest.fixture
def host_change_confirmed(monkeypatch: pytest.MonkeyPatch) -> None:
    """Answer the settings route's step-up for host settings, for tests of what
    the save does once it has passed. The step-up itself is covered by
    ``test_host_settings_confirmation.py``."""
    import importlib

    router = importlib.import_module("app.api.v1.settings.router")

    async def _passed(*_args: object, **_kwargs: object) -> str:
        return "password"

    monkeypatch.setattr(router, "require_operator_stepup", _passed)


@pytest.fixture(autouse=True)
def _fresh_sweep_budget() -> Iterator[None]:
    """The discovery sweep's neighbour budget lives in Redis and outlasts a
    test; give each one its own, in memory (#6123). The dispatcher's list of
    outstanding sweeps likewise gets its own keys.

    Not the ``monkeypatch`` fixture: asking for it here would set it up before
    the database fixtures, and so undo a test's own patches (of the event
    loop's ``getaddrinfo``, say) only after their teardown has used them."""
    from app.services.ipam import sweep_budget, sweep_queue

    budget = sweep_budget.LocalBudget()
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(sweep_queue, "PREFIX", f"test:ipam-sweep:{uuid.uuid4().hex}:")
        patch.setattr(sweep_budget, "get_budget", lambda: budget)
        patch.setattr(sweep_budget, "_local", sweep_budget.LocalBudget())
        yield


@pytest.fixture(autouse=True)
def _serialise_restore_replays(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    import asyncio
    import fcntl

    from app.services.backup import restore as _restore

    original = _restore._replay_clean

    async def _locked_replay(*args, **kwargs):
        fd = os.open(_RESTORE_LOCK_PATH, os.O_CREAT | os.O_RDWR, 0o666)
        try:
            await asyncio.to_thread(fcntl.flock, fd, fcntl.LOCK_EX)
            return await original(*args, **kwargs)
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)

    monkeypatch.setattr(_restore, "_replay_clean", _locked_replay)
    yield
