"""How many addresses the discovery sweeps may have in a neighbour table at once.

The worker usually reaches a LAN through its node, so the node asks ARP for
every pinged address. Its neighbour table holds 1024 entries by default
(``gc_thresh3``), shared by the node and all its pods; when it is full the node
drops further pings without telling anyone (#6123). An entry cannot be given up
while its address is being asked for (3 s), and one that answered stays for
15 to 45 s.

So all sweeps draw on one budget, kept in Redis: a sweep books addresses before
it pings them, and afterwards says how many answered. A silent address is
charged for ``SILENT_HOLD_S``, an answering one for ``ANSWERED_HOLD_S``. With
Redis unreachable the budget is kept per process.
"""

from __future__ import annotations

import asyncio
import time
import uuid
from dataclasses import dataclass
from typing import Any

import structlog

from app.config import settings
from app.core.redis_client import make_sync_redis

logger = structlog.get_logger(__name__)

# Half of the default table, so the node, its pods and ARP keep the other half.
TABLE_SHARE = 512
# Most addresses booked in one step: a /24 goes out in one.
STEP = 256
# A step is not cut smaller than this to fill what is left of the budget.
MIN_STEP = 64
SILENT_HOLD_S = 3.5
# ``base_reachable_time`` is 30 s, randomised up to 45 s, and a stale entry is
# only reclaimed once it has been stale for 5 s.
ANSWERED_HOLD_S = 50.0

KEY = "spatium:ipam-sweep:neighbours"

# Members are ``<booking>:<addresses>``, scored by when they are released (ms).
# Returns {granted, wait_ms}.
_TAKE_LUA = """
local t = redis.call('TIME')
local now = t[1] * 1000 + math.floor(t[2] / 1000)
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', now)
local items = redis.call('ZRANGE', KEYS[1], 0, -1, 'WITHSCORES')
local used = 0
for i = 1, #items, 2 do used = used + tonumber(string.match(items[i], ':(%d+)$')) end
local want, need = tonumber(ARGV[2]), tonumber(ARGV[3])
local free = tonumber(ARGV[1]) - used
if free >= need then
  local granted = math.min(want, free)
  redis.call('ZADD', KEYS[1], now + tonumber(ARGV[4]), ARGV[5] .. ':' .. granted)
  redis.call('PEXPIRE', KEYS[1], ARGV[6])
  return {granted, 0}
end
for i = 1, #items, 2 do
  free = free + tonumber(string.match(items[i], ':(%d+)$'))
  if free >= need then return {0, tonumber(items[i + 1]) - now} end
end
return {0, 1000}
"""

# Split a booking: the silent part keeps its release time, the answering part
# gets the longer one.
_SETTLE_LUA = """
local t = redis.call('TIME')
local now = t[1] * 1000 + math.floor(t[2] / 1000)
local booking = ARGV[1] .. ':' .. ARGV[2]
local score = redis.call('ZSCORE', KEYS[1], booking)
local answered = tonumber(ARGV[3])
if score then
  redis.call('ZREM', KEYS[1], booking)
  local silent = tonumber(ARGV[2]) - answered
  if silent > 0 then redis.call('ZADD', KEYS[1], score, ARGV[1] .. ':' .. silent) end
end
redis.call('ZADD', KEYS[1], now + tonumber(ARGV[4]), ARGV[1] .. 'a:' .. answered)
redis.call('PEXPIRE', KEYS[1], ARGV[5])
return 1
"""


class SweepBusy(Exception):
    """Other sweeps hold the budget for longer than the caller will wait."""

    def __init__(self, wait: float) -> None:
        super().__init__(f"neighbour budget busy for {wait:.0f} s")
        self.wait = wait


@dataclass
class Booking:
    ident: str
    count: int


class LocalBudget:
    """The budget of one process: the fallback, and what tests use."""

    def __init__(self) -> None:
        self._held: dict[str, tuple[float, int]] = {}  # id -> (release, count)

    def take(self, want: int, hold: float) -> tuple[Booking | None, float]:
        now = time.monotonic()
        self._held = {k: v for k, v in self._held.items() if v[0] > now}
        need = min(want, MIN_STEP)
        free = TABLE_SHARE - sum(count for _, count in self._held.values())
        if free >= need:
            booking = Booking(uuid.uuid4().hex, min(want, free))
            self._held[booking.ident] = (now + hold, booking.count)
            return booking, 0.0
        for release, count in sorted(self._held.values()):
            free += count
            if free >= need:
                return None, release - now
        return None, 1.0

    def settle(self, booking: Booking, answered: int) -> None:
        if not answered:
            return
        held = self._held.pop(booking.ident, None)
        if held is not None and booking.count > answered:
            self._held[booking.ident] = (held[0], booking.count - answered)
        self._held[booking.ident + "a"] = (time.monotonic() + ANSWERED_HOLD_S, answered)

    def close(self) -> None:
        pass  # nothing held open


_local = LocalBudget()


class RedisBudget:
    """The budget every worker process shares."""

    def __init__(self, key: str = KEY) -> None:
        self._key = key
        self._client: Any = None
        self._broken = False

    def _eval(self, script: str, *args: object) -> Any:
        if self._client is None:
            self._client = make_sync_redis(
                settings.redis_url, socket_connect_timeout=2.0, socket_timeout=2.0
            )
        return self._client.eval(script, 1, self._key, *args)

    def _fail(self, exc: Exception) -> None:
        # A broker blip must not stop discovery; this sweep still paces itself.
        logger.warning("ipam.discovery.budget_unavailable", error=str(exc))
        self._broken = True

    def take(self, want: int, hold: float) -> tuple[Booking | None, float]:
        if not self._broken:
            ident = uuid.uuid4().hex
            try:
                granted, wait_ms = self._eval(
                    _TAKE_LUA,
                    TABLE_SHARE,
                    want,
                    min(want, MIN_STEP),
                    int(hold * 1000),
                    ident,
                    int(2 * max(hold, ANSWERED_HOLD_S) * 1000),
                )
            except Exception as exc:  # noqa: BLE001 — any Redis failure
                self._fail(exc)
            else:
                if granted:
                    return Booking(ident, int(granted)), 0.0
                return None, int(wait_ms) / 1000
        return _local.take(want, hold)

    def settle(self, booking: Booking, answered: int) -> None:
        if not answered:
            return
        if not self._broken:
            try:
                self._eval(
                    _SETTLE_LUA,
                    booking.ident,
                    booking.count,
                    answered,
                    int(ANSWERED_HOLD_S * 1000),
                    int(2 * ANSWERED_HOLD_S * 1000),
                )
                return
            except Exception as exc:  # noqa: BLE001 — any Redis failure
                self._fail(exc)
        _local.settle(booking, answered)

    def close(self) -> None:
        if self._client is None:
            return
        try:
            self._client.close()
        except Exception as exc:  # noqa: BLE001 — any Redis failure
            logger.debug("ipam.discovery.budget_close_failed", error=str(exc))
        self._client = None


def get_budget() -> LocalBudget | RedisBudget:
    return RedisBudget()


async def take(
    budget: LocalBudget | RedisBudget, want: int, hold: float, max_wait: float | None = None
) -> Booking:
    """Book up to ``want`` addresses, waiting for room. Raises ``SweepBusy``
    instead when the wait would be longer than ``max_wait``."""
    while True:
        booking, wait = budget.take(want, hold)
        if booking is not None:
            return booking
        if max_wait is not None and wait > max_wait:
            raise SweepBusy(wait)
        await asyncio.sleep(max(wait, 0.05))
