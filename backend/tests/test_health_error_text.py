"""``/health/ready`` and ``/health/startup`` name a failed check's exception
class, not its message. The message is logged, redacted and short."""

from __future__ import annotations

from typing import Any

import pytest
from httpx import AsyncClient
from redis.asyncio.sentinel import MasterNotFoundError as AsyncMasterNotFoundError
from redis.sentinel import MasterNotFoundError

from app.api import health
from app.config import settings
from app.core import redis_client

_FIRST_VALUE = "probe-value-one"
_SECOND_VALUE = "probe-value-two"
# Port 1 on loopback: nothing listens, so every sentinel hop is refused.
_SENTINEL_URL = f"sentinel://:{_FIRST_VALUE}@127.0.0.1:1/0"
_ENDPOINTS = ("/health/ready", "/health/startup")


class _Log:
    def __init__(self) -> None:
        self.lines: list[str] = []

    def _add(self, event: str, **kw: Any) -> None:
        self.lines.append(f"{event} {kw}")

    info = warning = error = debug = _add


@pytest.fixture
def log(monkeypatch: pytest.MonkeyPatch) -> _Log:
    captured = _Log()
    monkeypatch.setattr(health, "logger", captured)
    return captured


def _assert_trimmed(text: str) -> None:
    assert _FIRST_VALUE not in text, text
    assert _SECOND_VALUE not in text, text


@pytest.mark.parametrize("path", _ENDPOINTS)
@pytest.mark.parametrize("second_value", ["", _SECOND_VALUE], ids=["plain", "sentinel-auth"])
@pytest.mark.asyncio
async def test_no_sentinel_answering_shows_the_class_only(
    client: AsyncClient,
    log: _Log,
    monkeypatch: pytest.MonkeyPatch,
    path: str,
    second_value: str,
) -> None:
    monkeypatch.setattr(settings, "redis_url", _SENTINEL_URL)
    monkeypatch.setattr(settings, "redis_sentinel_password", second_value)

    async def _schema_ok() -> tuple[str, str]:
        return "ok", "schema at head"

    monkeypatch.setattr(health, "_check_schema_ready", _schema_ok)

    response = await client.get(path)

    body = response.json()
    assert body["checks"]["redis"] == "error: MasterNotFoundError"
    # #5634: Redis is reported, not gated.
    assert response.status_code == 200, body
    assert body["status"] == "degraded"
    _assert_trimmed(response.text)
    redis_lines = [line for line in log.lines if "'redis'" in line]
    assert redis_lines, log.lines
    _assert_trimmed("\n".join(log.lines))


@pytest.mark.asyncio
async def test_sentinel_error_is_one_short_entry_per_sentinel(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Every caller logs this exception, not only the health probes."""
    monkeypatch.setattr(settings, "redis_sentinel_password", _SECOND_VALUE)
    client = redis_client.make_async_redis(_SENTINEL_URL)
    with pytest.raises(AsyncMasterNotFoundError) as async_error:
        await client.ping()
    await client.aclose()

    sync_client = redis_client.make_sync_redis(_SENTINEL_URL)
    with pytest.raises(MasterNotFoundError) as sync_error:
        sync_client.ping()
    sync_client.close()

    for error in (async_error, sync_error):
        message = str(error.value)
        _assert_trimmed(message)
        assert message.startswith("No master found for ")
        # why each sentinel did not answer stays readable
        assert "ConnectionError(" in message
        assert "<" not in message


@pytest.mark.parametrize(
    "upstream",
    [
        "No master found for 'mymaster' - <client a=probe-value-one>: oh no",
        "<client a=probe-value-one> gave up",
        "",
    ],
    ids=["other-separator", "no-service-name", "empty"],
)
def test_an_unknown_message_format_keeps_only_the_service_name(upstream: str) -> None:
    """A later redis-py that words this differently must not break the error."""
    message = redis_client._short_master_message("mymaster", MasterNotFoundError(upstream))
    assert message == "No master found for 'mymaster'"


_ERROR_TEXT = (
    "could not reach postgresql://app:probe-value-one@db.internal:5432/x "
    "(password=probe-value-two, host=db.internal)"
)


class _Broken:
    def __call__(self) -> Any:
        raise RuntimeError(_ERROR_TEXT)


@pytest.mark.parametrize("path", _ENDPOINTS)
@pytest.mark.asyncio
async def test_database_failure_shows_the_class_only(
    client: AsyncClient, log: _Log, monkeypatch: pytest.MonkeyPatch, path: str
) -> None:
    monkeypatch.setattr(health, "ProbeSessionLocal", _Broken())

    response = await client.get(path)

    assert response.status_code == 503
    assert response.json()["checks"]["database"] == "error: RuntimeError"
    assert "db.internal" not in response.text
    _assert_trimmed("\n".join(log.lines))
    assert any("RuntimeError" in line or "could not reach" in line for line in log.lines)


@pytest.mark.asyncio
async def test_failed_schema_read_shows_the_class_only(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def _schema_at_head(session_factory: Any = None) -> Any:
        return await real(session_factory=_Broken())

    real = health.schema_at_head
    monkeypatch.setattr(health, "schema_at_head", _schema_at_head)

    response = await client.get("/health/ready")

    assert response.status_code == 503
    assert response.json()["checks"]["schema"] == "error: schema check failed: RuntimeError"


class _Silent:
    def __call__(self) -> Any:
        raise TimeoutError()


@pytest.mark.asyncio
async def test_a_schema_read_error_without_text_still_answers_503(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def _schema_at_head(session_factory: Any = None) -> Any:
        return await real(session_factory=_Silent())

    real = health.schema_at_head
    monkeypatch.setattr(health, "schema_at_head", _schema_at_head)

    response = await client.get("/health/ready")

    assert response.status_code == 503
    assert response.json()["checks"]["schema"] == "error: schema check failed: TimeoutError"


@pytest.mark.asyncio
async def test_platform_health_log_lines_are_redacted(
    client: AsyncClient, log: _Log, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def _ping() -> None:
        raise RuntimeError(_ERROR_TEXT)

    monkeypatch.setattr(health, "_worker_ping", _ping)

    response = await client.get("/health/platform")

    assert response.status_code == 200
    assert any("celery-workers" in line for line in log.lines)
    _assert_trimmed("\n".join(log.lines))
