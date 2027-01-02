"""Unit tests for the Sentinel-aware Redis URL parsing (#272 Phase 3).

Pure-logic coverage of ``is_sentinel_url`` + ``_parse_sentinel_url``;
the actual ``make_async_redis`` / ``make_sync_redis`` construction
needs a live Sentinel so it's exercised in cluster e2e, not here.
"""

from __future__ import annotations

import errno
import socket

import pytest

from app.core.redis_client import _parse_sentinel_url, is_sentinel_url


def test_is_sentinel_url() -> None:
    assert is_sentinel_url("sentinel://h:26379/0")
    assert is_sentinel_url("redis+sentinel://h:26379/0")
    assert not is_sentinel_url("redis://h:6379/0")
    assert not is_sentinel_url("rediss://h:6379/0")


def test_parse_sentinel_url_multi_host_with_password() -> None:
    hosts, db, password = _parse_sentinel_url("sentinel://:s3cret@h1:26379,h2:26379,h3:26379/2")
    assert hosts == [("h1", 26379), ("h2", 26379), ("h3", 26379)]
    assert db == 2
    assert password == "s3cret"


def test_parse_sentinel_url_defaults_port_and_db() -> None:
    # Bare host (no port) defaults to 26379; missing db defaults to 0.
    hosts, db, password = _parse_sentinel_url("sentinel://a:26379,b/0")
    assert hosts == [("a", 26379), ("b", 26379)]
    assert db == 0
    assert password is None


def test_parse_sentinel_url_no_db_path() -> None:
    hosts, db, password = _parse_sentinel_url("sentinel://only:26379")
    assert hosts == [("only", 26379)]
    assert db == 0
    assert password is None


def test_sentinel_kwargs_propagates_socket_knobs() -> None:
    # #590 — the sentinel hops must inherit the caller's timeouts: without
    # them, connecting to a sentinel whose pod died with its node (but whose
    # FQDN still resolves for the ~20-40s until Kubernetes marks the node's
    # pods not-ready) hangs for the OS TCP timeout, and the api readiness
    # check rides that hang straight through the kubelet's 1s probe timeout.
    from app.core.redis_client import _sentinel_kwargs

    out = _sentinel_kwargs(
        "pw",
        {
            "socket_connect_timeout": 2,
            "socket_timeout": 2,
            "socket_keepalive": True,
            "db": 0,  # not a socket knob — must not leak
            "decode_responses": True,  # not a socket knob — must not leak
        },
    )
    assert out == {
        "socket_connect_timeout": 2,
        "socket_timeout": 2,
        "socket_keepalive": True,
        "password": "pw",
    }


def test_sentinel_kwargs_without_password_or_knobs() -> None:
    from app.core.redis_client import _sentinel_kwargs

    assert _sentinel_kwargs(None, {}) == {}
    assert _sentinel_kwargs(None, {"socket_timeout": 5}) == {"socket_timeout": 5}


# ── Default connect timeout (#925) ───────────────────────────────────
#
# #590 bounded the sentinel hops but did it at each call site. #925 is the
# call site that missed: the beat heartbeat passed no timeout at all, so
# its connect to a rebooting node's still-resolving sentinel was unbounded
# — measured still blocked at 60 s, against ~28 s to a clean
# MasterNotFoundError once bounded. These pin the default that makes the
# omission unrepresentable.


def test_default_connect_timeout_is_applied_when_caller_passes_nothing() -> None:
    from app.core.redis_client import DEFAULT_CONNECT_TIMEOUT_SECONDS, _with_default_timeouts

    assert _with_default_timeouts({}) == {"socket_connect_timeout": DEFAULT_CONNECT_TIMEOUT_SECONDS}


def test_caller_supplied_connect_timeout_wins() -> None:
    from app.core.redis_client import _with_default_timeouts

    assert _with_default_timeouts({"socket_connect_timeout": 0.5}) == {
        "socket_connect_timeout": 0.5
    }


def test_socket_timeout_is_never_defaulted() -> None:
    """The read timeout must stay opt-in.

    ``core.agent_wake`` parks a pub/sub connection waiting for a message
    that is *supposed* to be slow. A defaulted ``socket_timeout`` would tear
    that read down mid-wait and turn the wake bus into a reconnect loop, so
    the default deliberately bounds the connect only.
    """
    from app.core.redis_client import _with_default_timeouts

    assert "socket_timeout" not in _with_default_timeouts({})
    assert _with_default_timeouts({"socket_timeout": 9})["socket_timeout"] == 9


def test_default_reaches_a_plain_url_client() -> None:
    """End to end through the real constructor, not just the helper."""
    from app.core.redis_client import DEFAULT_CONNECT_TIMEOUT_SECONDS, make_async_redis

    client = make_async_redis("redis://127.0.0.1:6379/0")
    kwargs = client.connection_pool.connection_kwargs
    assert kwargs["socket_connect_timeout"] == DEFAULT_CONNECT_TIMEOUT_SECONDS


def test_default_reaches_the_sentinel_hops() -> None:
    """The hops are the half that hung — a default that stops at the master
    connection would leave the actual #925 path unbounded."""
    from app.core.redis_client import (
        DEFAULT_CONNECT_TIMEOUT_SECONDS,
        _sentinel_kwargs,
        _with_default_timeouts,
    )

    hop_kwargs = _sentinel_kwargs(None, _with_default_timeouts({}))
    assert hop_kwargs["socket_connect_timeout"] == DEFAULT_CONNECT_TIMEOUT_SECONDS


def test_a_new_client_asks_first_the_sentinel_that_answered_last(monkeypatch) -> None:
    # #7103 — Celery's addresses have the same names with a dot at the end, and
    # share the memory with the clients of ``REDIS_URL``.
    from redis.asyncio.sentinel import Sentinel
    from redis.sentinel import Sentinel as SentinelSync

    from app.core import redis_client

    def in_turn(kind, dot: str = "") -> list[str]:
        client = kind([(f"redis-{i}.x{dot}", 26379) for i in range(3)])
        return [s.connection_pool.connection_kwargs["host"] for s in client.sentinels]

    for kind in (Sentinel, SentinelSync):
        monkeypatch.setattr(redis_client, "_answered_last", None)
        assert in_turn(kind) == ["redis-0.x", "redis-1.x", "redis-2.x"]
        redis_client._remember_who_answered(kind([("redis-1.x", 26379)]))
        assert in_turn(kind) == ["redis-1.x", "redis-0.x", "redis-2.x"]
        assert in_turn(kind, ".") == ["redis-1.x.", "redis-0.x.", "redis-2.x."]


@pytest.mark.parametrize(
    "why, asked_of_five",
    [
        (socket.gaierror(socket.EAI_AGAIN, "DNS did not answer"), 2),
        (socket.gaierror(socket.EAI_NONAME, "its node is not ready"), 5),
        (TimeoutError("its node is gone"), 5),
        (ConnectionRefusedError(errno.ECONNREFUSED, "its pod starts"), 5),
    ],
    ids=lambda value: str(value.args[-1]) if isinstance(value, OSError) else None,
)
def test_only_dns_that_does_not_answer_ends_a_lookup_early(monkeypatch, why, asked_of_five) -> None:
    # #7103 — a name that DNS has no answer for holds a lookup for seconds. The
    # chart's three or five must not make it longer than the one name that Celery
    # had before. When DNS answers, each Sentinel is asked, to the last.
    from redis.backoff import NoBackoff
    from redis.connection import Connection
    from redis.exceptions import RedisError
    from redis.retry import Retry
    from redis.sentinel import MasterNotFoundError
    from redis.sentinel import Sentinel as SentinelSync

    from app.core import redis_client

    asked: list[str] = []

    def connect(self) -> None:
        asked.append(self.host)
        raise why

    monkeypatch.setattr(redis_client, "_answered_last", None)
    monkeypatch.setattr(Connection, "_connect", connect)
    names = [f"redis-{i}.x." for i in range(5)]
    once = {"retry": Retry(NoBackoff(), 0)}  # as celery_app.py has it
    client = SentinelSync([(name, 26379) for name in names], sentinel_kwargs=once)
    for _ in range(2):  # each lookup of a client begins anew
        asked.clear()
        with pytest.raises(MasterNotFoundError) as error:
            client.discover_master("mymaster")
        assert asked == names[:asked_of_five]
        assert str(error.value).count("DNS had no answer for two others") == 5 - asked_of_five
    # Outside a lookup each Sentinel is asked, whatever the last one met.
    for sentinel in client.sentinels:
        with pytest.raises(RedisError) as error:
            sentinel.sentinel_masters()
        assert "not asked" not in str(error.value)
