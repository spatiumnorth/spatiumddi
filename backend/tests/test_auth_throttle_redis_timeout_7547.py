"""#7547 — auth throttles fail promptly when Redis accepts and never answers."""

from __future__ import annotations

import asyncio
import time

import pytest

from app.core import auth_throttle


@pytest.mark.asyncio
async def test_sign_in_throttles_give_up_on_a_silent_redis(monkeypatch: pytest.MonkeyPatch) -> None:
    connected = asyncio.Event()

    async def silent(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        connected.set()
        try:
            while await reader.read(1024):
                pass
        finally:
            writer.close()
            await writer.wait_closed()

    server = await asyncio.start_server(silent, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    monkeypatch.setattr(auth_throttle.settings, "redis_url", f"redis://127.0.0.1:{port}/0")
    monkeypatch.setattr(auth_throttle, "_REDIS_SOCKET_TIMEOUT_SECONDS", 0.1, raising=False)
    started = time.monotonic()
    try:
        limited = await asyncio.wait_for(auth_throttle.login_rate_limited("203.0.113.7"), timeout=2)
        claim = await asyncio.wait_for(auth_throttle.claim_login_attempt("alice"), timeout=2)
    finally:
        server.close()
        await server.wait_closed()
    assert connected.is_set()
    assert limited is False
    assert claim.allowed is True
    assert time.monotonic() - started < 2
