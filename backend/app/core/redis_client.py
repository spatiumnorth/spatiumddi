"""Redis connection helper with Sentinel support (#272 Phase 3).

The app talks to Redis through ``redis.asyncio``. In a single-node
deployment ``redis_url`` is a plain ``redis://host:6379/0`` and
``aioredis.from_url`` handles it directly.

In an HA deployment (control-plane cluster, #272) Redis runs behind
Sentinel: the master can be any of N pods and moves on failover, so a
static Service can't track it. ``aioredis.from_url`` does NOT parse
``sentinel://`` URLs, so this helper detects that scheme, queries the
Sentinels for the current master, and returns a master-bound client.

Sentinel URL shape (emitted by the umbrella chart when
``redis.kind=sentinel``):

    sentinel://[:<password>@]host1:26379,host2:26379,host3:26379/<db>

The master name comes from ``settings.redis_sentinel_master``
(default ``mymaster``). The Sentinel auth password comes from
``settings.redis_sentinel_password`` when set, else the password
embedded in the URL.

**Connect timeouts default to bounded, here** (#925). ``REDIS_URL`` on a
multi-node control plane lists the sentinels by their *per-pod headless*
DNS names, deliberately, so a client can reach every sentinel mid-failover.
The cost is that those names keep resolving for the 20-40 s a node takes to
be marked NotReady, so a connect to a rebooting node's sentinel SYNs into a
black hole. With no ``socket_connect_timeout`` that connect is unbounded:
measured still blocked at 60 s (and past 5 min) against an unreachable
sentinel, versus ~28 s to a clean ``MasterNotFoundError`` once bounded.

#590 fixed that per call site, and #925 is the call site it missed — the
beat heartbeat, the one Redis caller in the codebase passing no timeout at
all. A default that call sites may override is the shape that cannot be
missed again; the alternative is a 15th caller getting it wrong.
"""

from __future__ import annotations

import asyncio
import functools
import re
import socket
import threading
from typing import Any
from urllib.parse import urlparse

import redis as redis_sync
import redis.asyncio as aioredis
from redis.asyncio.sentinel import MasterNotFoundError as AsyncMasterNotFoundError
from redis.asyncio.sentinel import Sentinel
from redis.exceptions import ConnectionError as RedisConnectionError
from redis.sentinel import MasterNotFoundError
from redis.sentinel import Sentinel as SentinelSync

from app.config import settings

_SENTINEL_SCHEMES = ("sentinel://", "redis+sentinel://")

# Applied when a caller passes no ``socket_connect_timeout`` (#925). Matches
# what the health checks already choose, so the codebase has one number.
DEFAULT_CONNECT_TIMEOUT_SECONDS = 2.0

# The ``socket_timeout`` for a client that only sends commands, and that a
# request is waiting on: a Redis that accepts the connection and never answers
# then counts as down (#7547, #7591).
ANSWER_TIMEOUT_SECONDS = 2.0

# One limit over a whole operation, for callers that must end soon: a
# ``socket_timeout`` bounds each read, and a Sentinel-bound client retries.
# Longer than the connect timeout, so that one dead Sentinel can be passed.
OPERATION_TIMEOUT_SECONDS = 3.0

# The `` - SomeError('...')`` tail of each sentinel's entry in redis-py's
# ``MasterNotFoundError``.
_SENTINEL_ERROR_RE = re.compile(r" - (\w+Error\(.*?\))(?=, <|$)")


def _short_master_message(service_name: str, exc: Exception) -> str:
    """A short ``MasterNotFoundError`` message: the error per sentinel,
    without redis-py's description of the client.

    Built from the service name and the matched errors only, so a redis-py
    that words its message differently leaves just the first part.
    """
    message = f"No master found for {service_name!r}"
    errors = ", ".join(_SENTINEL_ERROR_RE.findall(str(exc)))
    return f"{message} : {errors}" if errors else message


def _quiet_master_errors() -> None:
    """Shorten the error of both redis-py ``Sentinel`` classes (each raises
    its own ``MasterNotFoundError``).

    Done on the classes, so it also covers the clients kombu and the Celery
    result backend build for themselves. The exception type is unchanged.
    """
    sync_discover = SentinelSync.discover_master
    async_discover = Sentinel.discover_master

    @functools.wraps(sync_discover)
    def discover_master(self: Any, service_name: str, *args: Any, **kwargs: Any) -> Any:
        _lookup.names_lost = 0
        try:
            master = sync_discover(self, service_name, *args, **kwargs)
        except MasterNotFoundError as exc:
            raise MasterNotFoundError(_short_master_message(service_name, exc)) from None
        finally:
            _lookup.names_lost = None
        _remember_who_answered(self)
        return master

    @functools.wraps(async_discover)
    async def discover_master_async(self: Any, service_name: str, *args: Any, **kwargs: Any) -> Any:
        try:
            master = await async_discover(self, service_name, *args, **kwargs)
        except AsyncMasterNotFoundError as exc:
            raise AsyncMasterNotFoundError(_short_master_message(service_name, exc)) from None
        _remember_who_answered(self)
        return master

    SentinelSync.discover_master = discover_master  # type: ignore[method-assign]
    Sentinel.discover_master = discover_master_async  # type: ignore[method-assign]


_quiet_master_errors()

# The Sentinel that named a master last, in this process (#7103).
_answered_last: tuple[str, int] | None = None


def _name_and_port(at: Any) -> tuple[str, int]:
    """One Sentinel, however it is written: Celery's addresses have a dot at
    the end of its name, ``REDIS_URL`` has none."""
    return at[0].rstrip("."), int(at[1])


def _remember_who_answered(client: Any) -> None:
    """redis-py has just put the Sentinel that answered at the top of its list."""
    global _answered_last
    at = client.sentinels[0].connection_pool.connection_kwargs
    _answered_last = _name_and_port((at["host"], at["port"]))


def _begin_with_who_answered_last(sentinel_class: Any) -> None:
    """Let each new client of ``sentinel_class`` ask first the Sentinel that
    another client had the last answer from.

    A client asks in the order of its list and waits two seconds for each
    Sentinel of a lost node. redis-py remembers who answered, but only within
    one client, and kombu makes two for every channel. While the first Sentinel
    of the list was gone, each job on a new connection took four seconds to
    send, and the worker's liveness probe thirteen (#7103).
    """
    init = sentinel_class.__init__

    @functools.wraps(init)
    def init_in_turn(self: Any, sentinels: Any, *args: Any, **kwargs: Any) -> None:
        in_turn = sorted(sentinels, key=lambda at: _name_and_port(at) != _answered_last)
        init(self, in_turn, *args, **kwargs)

    sentinel_class.__init__ = init_in_turn


for _sentinel_class in (SentinelSync, Sentinel):
    _begin_with_who_answered_last(_sentinel_class)


class _Lookup(threading.local):
    """The lookup of the master that this thread is at."""

    # Sentinels' names that DNS had no answer for. None: at no lookup.
    names_lost: int | None = None


_lookup = _Lookup()


def _give_up_when_dns_is_away() -> None:
    """A lookup asks no more Sentinels after two whose names the cluster's DNS
    had no answer for (#7103).

    Such a name holds the lookup for seconds, which no socket timeout bounds,
    and a third would most likely do so too. With two, a lookup takes no longer
    than when Celery's addresses had one name, which the resolver tried twice,
    and a worker makes ten lookups while it stops (``DNS_LOOKUP_STALL_S`` in
    celery_app.py). Only for clients that are not async: Celery builds those.

    Nothing else counts. When DNS answers, and the node behind the name is gone
    or its Sentinel is silent, the next one is asked, to the last of them. So it
    is when DNS does not know the name, because that node is not ready.
    """
    ask = redis_sync.Redis.sentinel_masters

    @functools.wraps(ask)
    def sentinel_masters(self: Any, *args: Any, **kwargs: Any) -> Any:
        if _lookup.names_lost == 2:
            raise RedisConnectionError("not asked, DNS had no answer for two others")
        try:
            return ask(self, *args, **kwargs)
        except RedisConnectionError as exc:
            unanswered = getattr(exc.__context__, "errno", None) == socket.EAI_AGAIN
            if unanswered and _lookup.names_lost is not None:
                _lookup.names_lost += 1
            raise

    redis_sync.Redis.sentinel_masters = sentinel_masters  # type: ignore[method-assign]


_give_up_when_dns_is_away()


def _with_default_timeouts(kwargs: dict[str, Any]) -> dict[str, Any]:
    """Bound the CONNECT, and only the connect.

    ``socket_timeout`` is deliberately NOT defaulted. It bounds every socket
    *read*, and ``core.agent_wake`` parks a pub/sub connection on
    ``get_message(timeout=…)`` for up to a full wake tick waiting for a
    message that is supposed to be slow in arriving — a default read timeout
    would tear that down mid-wait and turn the wake bus into a reconnect
    loop. Callers that only ever issue request/response commands pass
    ``socket_timeout=ANSWER_TIMEOUT_SECONDS`` themselves;
    ``tests/test_redis_silent_7547.py`` fails one that does not.
    """
    if "socket_connect_timeout" not in kwargs:
        kwargs = {**kwargs, "socket_connect_timeout": DEFAULT_CONNECT_TIMEOUT_SECONDS}
    return kwargs


def is_sentinel_url(url: str) -> bool:
    return url.startswith(_SENTINEL_SCHEMES)


def _parse_sentinel_url(url: str) -> tuple[list[tuple[str, int]], int, str | None]:
    """Return (sentinel_hosts, db, password) from a sentinel:// URL.

    netloc may carry a leading ``[:password@]`` plus a comma-separated
    host:port list. Path is the redis db index.
    """
    parsed = urlparse(url)
    password = parsed.password
    # ``parsed.netloc`` includes any ``user:pass@`` prefix; strip it to
    # get the host list (urlparse only exposes the FIRST host via
    # parsed.hostname, so we parse the raw netloc ourselves).
    hostpart = parsed.netloc.rsplit("@", 1)[-1]
    hosts: list[tuple[str, int]] = []
    for hp in hostpart.split(","):
        hp = hp.strip()
        if not hp:
            continue
        host, _, port = hp.partition(":")
        hosts.append((host, int(port) if port else 26379))
    db = 0
    path = parsed.path.lstrip("/")
    if path:
        db = int(path)
    return hosts, db, password


def make_async_redis(url: str, **kwargs: Any) -> aioredis.Redis:
    """Return an async Redis client for ``url``.

    Plain ``redis://`` / ``rediss://`` URLs go straight through
    ``from_url``. ``sentinel://`` URLs resolve the current master via
    Sentinel and return a master-bound client that re-resolves on
    reconnect (so it follows failover).

    A caller that passes no ``socket_connect_timeout`` gets
    ``DEFAULT_CONNECT_TIMEOUT_SECONDS`` (#925); passing one overrides it.
    """
    kwargs = _with_default_timeouts(kwargs)
    if not is_sentinel_url(url):
        return aioredis.from_url(url, **kwargs)

    hosts, db, url_password = _parse_sentinel_url(url)
    sentinel_password = settings.redis_sentinel_password or url_password
    sentinel = Sentinel(
        hosts,
        sentinel_kwargs=_sentinel_kwargs(sentinel_password, kwargs),
        password=url_password,
        **kwargs,
    )
    return sentinel.master_for(
        settings.redis_sentinel_master,
        db=db,
        password=url_password,
    )


# One pooled client per event loop for the hot, unauthenticated probe paths
# (#3693). ``/health/ready`` used to build a client — a fresh connection pool
# — on every call and close it again, so every kubelet probe and every
# load-balancer check paid a TCP connect plus the client's connect handshake
# (``CLIENT SETINFO`` since redis-py 5; more round trips on later majors) for
# a single PING. Under a probe-heavy soak that handshake was most of the
# endpoint's CPU. A shared pool keeps the connections; the timeouts and the
# Sentinel re-resolution are the pool's own, so a failover is still followed
# and a dead host still costs its bounded timeout.
#
# Keyed on the running loop (an asyncio connection cannot cross loops), the
# URL + kwargs, and the factory itself, so a test that monkeypatches
# ``make_async_redis`` gets its own client rather than a previous test's.
_shared: tuple[Any, ...] | None = None


def shared_async_redis(url: str, **kwargs: Any) -> aioredis.Redis:
    """Return the process's pooled client for ``url`` on the running loop.

    Callers must NOT ``aclose()`` it. Same construction (and the same #925
    default connect timeout) as ``make_async_redis``.
    """
    global _shared
    loop = asyncio.get_running_loop()
    factory = make_async_redis
    key = (loop, url, tuple(sorted(kwargs.items())), factory)
    if _shared is not None and _shared[:4] == key:
        return _shared[4]  # type: ignore[no-any-return]
    client = factory(url, **kwargs)
    _shared = (*key, client)
    return client


def _sentinel_kwargs(password: str | None, kwargs: dict[str, Any]) -> dict[str, Any]:
    """Connection kwargs for the SENTINEL hops, not just the master hop.

    #590 — ``**kwargs`` (socket timeouts et al.) only reaches the
    master-bound connection pool; the Sentinel objects that
    ``discover_master`` iterates get ``sentinel_kwargs``, which carried
    ONLY the password. So a caller's ``socket_connect_timeout=2`` did
    not bound the sentinel hops at all: connecting to a sentinel whose
    pod died with its node — but whose headless FQDN still resolves for
    the ~20-40 s until Kubernetes marks the node's pods not-ready —
    hangs for the OS TCP connect timeout (minutes, SYNs into a black
    hole). The api's readiness check walks exactly that path on every
    probe, so ``/health/ready`` blew straight through the kubelet's 1 s
    probe timeout and the api sat NotReady cluster-wide during exactly
    the window a node loss must be survivable (observed live 2026-07-12,
    kill_leader drill on a nested 3-node rig). Propagate the socket
    knobs so a dead sentinel costs its timeout, not minutes."""
    out: dict[str, Any] = {
        k: v
        for k, v in kwargs.items()
        if k in ("socket_connect_timeout", "socket_timeout", "socket_keepalive")
    }
    if password:
        out["password"] = password
    return out


def make_sync_redis(url: str, **kwargs: Any) -> redis_sync.Redis:
    """Synchronous counterpart of ``make_async_redis`` — for the Celery
    tasks (e.g. the beat heartbeat) that run outside the asyncio loop.

    Same default connect timeout, and this is the path that needed it: the
    beat heartbeat called it with no kwargs at all (#925).
    """
    kwargs = _with_default_timeouts(kwargs)
    if not is_sentinel_url(url):
        return redis_sync.from_url(url, **kwargs)

    hosts, db, url_password = _parse_sentinel_url(url)
    sentinel_password = settings.redis_sentinel_password or url_password
    sentinel = SentinelSync(
        hosts,
        sentinel_kwargs=_sentinel_kwargs(sentinel_password, kwargs),
        password=url_password,
        **kwargs,
    )
    return sentinel.master_for(
        settings.redis_sentinel_master,
        db=db,
        password=url_password,
    )
