"""#7537 — a Redis that accepts and never answers does not hold the recovery command."""

from __future__ import annotations

import asyncio

import pytest

from app.core import auth_throttle


async def test_a_redis_that_never_answers_is_given_up_on(monkeypatch: pytest.MonkeyPatch) -> None:
    connected = asyncio.Event()

    async def silent(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        connected.set()
        while await reader.read(1024):
            pass
        writer.close()

    server = await asyncio.start_server(silent, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    monkeypatch.setattr(auth_throttle.settings, "redis_url", f"redis://127.0.0.1:{port}/0")
    monkeypatch.setattr(auth_throttle, "_CLEAR_TIMEOUT_SECONDS", 0.5, raising=False)
    try:
        await asyncio.wait_for(auth_throttle.clear_login_throttle("admin"), timeout=10)
    finally:
        server.close()
    assert connected.is_set()
