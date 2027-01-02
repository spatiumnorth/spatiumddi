"""Which scheduled discovery sweeps are on the queue or running (#6123).

A sweep can now take minutes, waiting for the neighbour budget. Queueing every
due subnet each minute would then pile copies onto the broker and fill every
worker slot with sleeping sweeps, so the dispatcher keeps at most
``MAX_OUTSTANDING`` at a time, oldest due first. Sweeps an operator asks for are
not counted.

On a small worker the bound is lower (#6268): scheduled sweeps and nmap's
subnet scans in several parts (#6130) together leave one pool process free, so
that **Discover now** starts at once. The size is that of the worker process
that decides (``set_pool_size``); with several workers of that size the bound is
still for all of them together. A pool of one process has none to leave free.

A place is a short lease. A queued sweep has ``QUEUED_TTL_S`` to start; a
running one renews its lease every ``HEARTBEAT_S``, so a killed worker's places
are free again within ``RUNNING_TTL_S``. A scheduled sweep that starts without
a place takes a free one or does nothing, which also drains messages queued by
a release that kept no places.

Advisory: with Redis unreachable nothing is remembered, and nothing fails.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

import structlog

from app.config import settings
from app.core.redis_client import make_sync_redis

logger = structlog.get_logger(__name__)

# Two, so a worker's other slots stay free for everything else on its queues.
MAX_OUTSTANDING = 2
# The two kinds of long task that hold places.
SWEEPS = "outstanding"
SCANS = "nmap-subnet-scan"
# A subnet scan the sweeps keep out says so for this long; it asks again well
# within it, and one cancelled meanwhile is forgotten after it.
SCAN_WAITING_TTL_S = 30
# A queued sweep that has not started by then (its message was lost) frees its
# place.
QUEUED_TTL_S = 300
# A running sweep renews its place this often, and loses it this long after the
# last renewal (its worker died).
HEARTBEAT_S = 20.0
RUNNING_TTL_S = 90
# A subnet whose sweep raised is left alone this long, so it cannot hold a
# place every minute and starve the others.
FAILED_COOLDOWN_S = 600

PREFIX = "spatium:ipam-sweep:"

# This worker's pool size, None until the worker has said (never, outside one).
_pool_size: int | None = None


def set_pool_size(size: int | None) -> None:
    """Set in the worker's main process before the pool forks."""
    global _pool_size
    _pool_size = size


def long_task_places() -> int:
    """How many sweeps and subnet scans together may be out."""
    if not _pool_size:
        return MAX_OUTSTANDING + 1  # nothing known: each kind's own bound
    return max(1, _pool_size - 1)


# Count and take in one step: the beat tick and a finished sweep dispatch at
# the same moment. KEYS: own places, the other kind's, the waiting-scan mark.
# A waiting scan counts as one more against the sweeps, which therefore do not
# take the next place from under it.
_TAKE = """
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', ARGV[1])
redis.call('ZREMRANGEBYSCORE', KEYS[2], '-inf', ARGV[1])
if redis.call('ZSCORE', KEYS[1], ARGV[3]) then return 0 end
if redis.call('ZCARD', KEYS[1]) >= tonumber(ARGV[4]) then return 0 end
local out = redis.call('ZCARD', KEYS[1]) + redis.call('ZCARD', KEYS[2])
local scan = ARGV[7] == '1'
if not scan then out = out + redis.call('EXISTS', KEYS[3]) end
if out >= tonumber(ARGV[6]) then
  if scan then redis.call('SET', KEYS[3], '1', 'EX', ARGV[8]) end
  return 0
end
redis.call('ZADD', KEYS[1], ARGV[2], ARGV[3])
redis.call('EXPIRE', KEYS[1], ARGV[5])
if scan then redis.call('DEL', KEYS[3]) end
return 1
"""


class SweepQueue:
    def __init__(self, name: str = SWEEPS, places: int = MAX_OUTSTANDING) -> None:
        """``name`` and ``places`` give another kind of long task its own
        places (nmap's subnet scans, #6130)."""
        self._outstanding = f"{PREFIX}{name}"
        self._scan = name == SCANS
        self._other = f"{PREFIX}{SWEEPS if self._scan else SCANS}"
        self._waiting_scan = f"{PREFIX}scan-waiting"
        self._places = places
        self._client: Any = None

    def _redis(self) -> Any:
        if self._client is None:
            self._client = make_sync_redis(
                settings.redis_url, socket_connect_timeout=2.0, socket_timeout=2.0
            )
        return self._client

    def _failed_key(self, subnet_id: str) -> str:
        return f"{PREFIX}failed:{subnet_id}"

    def room(self) -> int:
        """How many more scheduled sweeps may be queued."""
        try:
            client = self._redis()
            now = time.time()
            client.zremrangebyscore(self._outstanding, "-inf", now)
            client.zremrangebyscore(self._other, "-inf", now)
            own = int(client.zcard(self._outstanding))
            out = own + int(client.zcard(self._other))
            if not self._scan:
                out += int(client.exists(self._waiting_scan))
            return max(0, min(self._places - own, long_task_places() - out))
        except Exception as exc:  # noqa: BLE001 — any Redis failure
            logger.warning("ipam.discovery.queue_unavailable", error=str(exc))
            return min(self._places, long_task_places())

    def waiting(self, subnet_id: str) -> bool:
        """Already queued or running, or failed a moment ago."""
        try:
            client = self._redis()
            return client.zscore(self._outstanding, subnet_id) is not None or bool(
                client.exists(self._failed_key(subnet_id))
            )
        except Exception as exc:  # noqa: BLE001 — any Redis failure
            logger.debug("ipam.discovery.queue_unavailable", error=str(exc))
            return False

    def take(self, subnet_id: str, ttl: float = QUEUED_TTL_S) -> bool:
        """Take a free place. False when there is none, or the subnet has one."""
        try:
            now = time.time()
            return bool(
                self._redis().eval(
                    _TAKE,
                    3,
                    self._outstanding,
                    self._other,
                    self._waiting_scan,
                    now,
                    now + ttl,
                    subnet_id,
                    self._places,
                    max(QUEUED_TTL_S, RUNNING_TTL_S),
                    long_task_places(),
                    int(self._scan),
                    SCAN_WAITING_TTL_S,
                )
            )
        except Exception as exc:  # noqa: BLE001 — any Redis failure
            logger.debug("ipam.discovery.queue_unavailable", error=str(exc))
            return True

    def claim(self, subnet_id: str, ttl: float = QUEUED_TTL_S) -> None:
        """Renew a place."""
        try:
            client = self._redis()
            client.zadd(self._outstanding, {subnet_id: time.time() + ttl})
            client.expire(self._outstanding, max(QUEUED_TTL_S, RUNNING_TTL_S))
        except Exception as exc:  # noqa: BLE001 — any Redis failure
            logger.debug("ipam.discovery.queue_unavailable", error=str(exc))

    def start(self, subnet_id: str) -> bool:
        """Whether a scheduled sweep may run: it holds a place, or one is free."""
        try:
            held = self._redis().zscore(self._outstanding, subnet_id) is not None
        except Exception as exc:  # noqa: BLE001 — any Redis failure
            logger.debug("ipam.discovery.queue_unavailable", error=str(exc))
            held = False
        if not held:
            return self.take(subnet_id, RUNNING_TTL_S)
        self.claim(subnet_id, RUNNING_TTL_S)
        return True

    @contextmanager
    def renewing(self, subnet_id: str) -> Iterator[None]:
        """Keep the place while the sweep runs, however long it waits."""
        stop = threading.Event()

        def beat() -> None:
            while not stop.wait(HEARTBEAT_S):
                self.claim(subnet_id, RUNNING_TTL_S)

        thread = threading.Thread(target=beat, name="sweep-place", daemon=True)
        thread.start()
        try:
            yield
        finally:
            stop.set()
            thread.join(timeout=5)

    def release(self, subnet_id: str, *, failed: bool = False) -> None:
        try:
            client = self._redis()
            if failed:
                client.set(self._failed_key(subnet_id), "1", ex=FAILED_COOLDOWN_S)
            client.zrem(self._outstanding, subnet_id)
        except Exception as exc:  # noqa: BLE001 — any Redis failure
            logger.debug("ipam.discovery.queue_unavailable", error=str(exc))

    def close(self) -> None:
        if self._client is None:
            return
        try:
            self._client.close()
        except Exception as exc:  # noqa: BLE001 — any Redis failure
            logger.debug("ipam.discovery.queue_close_failed", error=str(exc))
        self._client = None


__all__ = [
    "MAX_OUTSTANDING",
    "QUEUED_TTL_S",
    "RUNNING_TTL_S",
    "SCANS",
    "SweepQueue",
    "long_task_places",
    "set_pool_size",
]
