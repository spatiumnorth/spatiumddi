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
Redis unreachable the budget is kept per process, at a quarter of the size.

A sweep an operator asked for is booked first: while it waits, scheduled sweeps
get nothing new, so **Discover now** does not stand behind a backlog.

An nmap scan of a subnet draws on the same budget, a part at a time
(``services.nmap.pacing``, #6130). It cannot say how long a part will take, so
it renews the booking while nmap runs and settles it when nmap has ended.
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
# The appliance's nodes hold 8192 entries (60-spatium-net.conf).
APPLIANCE_TABLE_SHARE = 4096
# Each worker process's part of the budget when Redis cannot say what the
# others hold.
_FALLBACK_DIVISOR = 4
# How long past the expected wait room stays reserved for a waiting
# operator-asked sweep.
_PRIORITY_GRACE_MS = 10_000
# Most addresses booked in one step: a /24 goes out in one.
STEP = 256
# A step is not cut smaller than this to fill what is left of the budget.
MIN_STEP = 64
SILENT_HOLD_S = 3.5
# ``base_reachable_time`` is 30 s, randomised up to 45 s, and a stale entry is
# only reclaimed once it has been stale for 5 s.
ANSWERED_HOLD_S = 50.0

KEY = "spatium:ipam-sweep:neighbours"


def table_share() -> int:
    """The budget: the operator's setting, else by what the node is known to
    hold. A pod cannot read the node's own limit."""
    configured = settings.ipam_sweep_neighbour_budget
    if configured > 0:
        return max(configured, MIN_STEP)
    return APPLIANCE_TABLE_SHARE if settings.appliance_mode else TABLE_SHARE


# Members are ``<booking>:<addresses>``, scored by when they are released (ms).
# KEYS[2] exists while an operator-asked sweep waits. Returns {granted, wait_ms}.
_TAKE_LUA = """
local t = redis.call('TIME')
local now = t[1] * 1000 + math.floor(t[2] / 1000)
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', now)
local items = redis.call('ZRANGE', KEYS[1], 0, -1, 'WITHSCORES')
local used = 0
for i = 1, #items, 2 do used = used + tonumber(string.match(items[i], ':(%d+)$')) end
local want, need = tonumber(ARGV[2]), tonumber(ARGV[3])
local free = tonumber(ARGV[1]) - used
local first = ARGV[7] == '1'
if not first and redis.call('EXISTS', KEYS[2]) == 1 then return {0, 1000} end
if free >= need then
  local granted = math.min(want, free)
  redis.call('ZADD', KEYS[1], now + tonumber(ARGV[4]), ARGV[5] .. ':' .. granted)
  redis.call('PEXPIRE', KEYS[1], ARGV[6])
  if first then redis.call('DEL', KEYS[2]) end
  return {granted, 0}
end
local wait = 1000
for i = 1, #items, 2 do
  free = free + tonumber(string.match(items[i], ':(%d+)$'))
  if free >= need then wait = tonumber(items[i + 1]) - now break end
end
if first then redis.call('SET', KEYS[2], '1', 'PX', wait + tonumber(ARGV[8])) end
return {0, wait}
"""

# Split a booking: the silent part keeps its release time, the answering part
# gets the longer one.
_SETTLE_LUA = """
local t = redis.call('TIME')
local now = t[1] * 1000 + math.floor(t[2] / 1000)
local booking = ARGV[1] .. ':' .. ARGV[2]
local score = redis.call('ZSCORE', KEYS[1], booking)
local answered = tonumber(ARGV[3])
if score then redis.call('ZREM', KEYS[1], booking) end
local silent = tonumber(ARGV[2]) - answered
local silent_ms = tonumber(ARGV[6])
if silent > 0 then
  if silent_ms >= 0 then score = now + silent_ms end
  if score then redis.call('ZADD', KEYS[1], score, ARGV[1] .. ':' .. silent) end
end
if answered > 0 then
  redis.call('ZADD', KEYS[1], now + tonumber(ARGV[4]), ARGV[1] .. 'a:' .. answered)
end
redis.call('PEXPIRE', KEYS[1], ARGV[5])
return 1
"""

# Push a booking's release time out, if it is still there.
_RENEW_LUA = """
local t = redis.call('TIME')
local now = t[1] * 1000 + math.floor(t[2] / 1000)
redis.call('ZADD', KEYS[1], 'XX', now + tonumber(ARGV[2]), ARGV[1])
redis.call('PEXPIRE', KEYS[1], ARGV[3])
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
        self._first_until = 0.0  # an operator-asked sweep is waiting

    def take(
        self, want: int, hold: float, first: bool = False, share: int | None = None
    ) -> tuple[Booking | None, float]:
        now = time.monotonic()
        if not first and self._first_until > now:
            return None, 1.0
        self._held = {k: v for k, v in self._held.items() if v[0] > now}
        need = min(want, MIN_STEP)
        total = table_share() if share is None else share
        free = total - sum(count for _, count in self._held.values())
        if free >= need:
            booking = Booking(uuid.uuid4().hex, min(want, free))
            self._held[booking.ident] = (now + hold, booking.count)
            if first:
                self._first_until = 0.0
            return booking, 0.0
        wait = 1.0
        for release, count in sorted(self._held.values()):
            free += count
            if free >= need:
                wait = release - now
                break
        if first:
            self._first_until = now + wait + _PRIORITY_GRACE_MS / 1000
        return None, wait

    def settle(
        self,
        booking: Booking,
        answered: int,
        silent_hold: float | None = None,
        answered_hold: float | None = None,
    ) -> None:
        """``silent_hold`` restarts the silent part's hold from now; without it
        that part keeps the release time it was booked with. ``answered_hold``
        replaces ``ANSWERED_HOLD_S``."""
        if not answered and silent_hold is None:
            return
        held = self._held.pop(booking.ident, None)
        silent = booking.count - answered
        if silent > 0:
            if silent_hold is not None:
                self._held[booking.ident] = (time.monotonic() + silent_hold, silent)
            elif held is not None:
                self._held[booking.ident] = (held[0], silent)
        if answered:
            release = time.monotonic() + (answered_hold or ANSWERED_HOLD_S)
            self._held[booking.ident + "a"] = (release, answered)

    def renew(self, booking: Booking, hold: float) -> None:
        if booking.ident in self._held:
            self._held[booking.ident] = (time.monotonic() + hold, booking.count)

    def close(self) -> None:
        pass  # nothing held open


_local = LocalBudget()


class RedisBudget:
    """The budget every worker process shares."""

    def __init__(self, key: str = KEY) -> None:
        self._key = key
        self._client: Any = None
        self._broken = False

    def _eval(self, script: str, keys: list[str], *args: object) -> Any:
        if self._client is None:
            self._client = make_sync_redis(
                settings.redis_url, socket_connect_timeout=2.0, socket_timeout=2.0
            )
        return self._client.eval(script, len(keys), *keys, *args)

    def _fail(self, exc: Exception) -> None:
        # A broker blip must not stop discovery; this sweep still paces itself.
        logger.warning("ipam.discovery.budget_unavailable", error=str(exc))
        self._broken = True

    def take(self, want: int, hold: float, first: bool = False) -> tuple[Booking | None, float]:
        if not self._broken:
            ident = uuid.uuid4().hex
            try:
                granted, wait_ms = self._eval(
                    _TAKE_LUA,
                    [self._key, f"{self._key}:first"],
                    table_share(),
                    want,
                    min(want, MIN_STEP),
                    int(hold * 1000),
                    ident,
                    int(2 * max(hold, ANSWERED_HOLD_S) * 1000),
                    int(first),
                    _PRIORITY_GRACE_MS,
                )
            except Exception as exc:  # noqa: BLE001 — any Redis failure
                self._fail(exc)
            else:
                if granted:
                    return Booking(ident, int(granted)), 0.0
                return None, int(wait_ms) / 1000
        return _local.take(want, hold, first, share=table_share() // _FALLBACK_DIVISOR)

    def settle(
        self,
        booking: Booking,
        answered: int,
        silent_hold: float | None = None,
        answered_hold: float | None = None,
    ) -> None:
        if not answered and silent_hold is None:
            return
        if not self._broken:
            try:
                self._eval(
                    _SETTLE_LUA,
                    [self._key],
                    booking.ident,
                    booking.count,
                    answered,
                    int((answered_hold or ANSWERED_HOLD_S) * 1000),
                    int(2 * (answered_hold or ANSWERED_HOLD_S) * 1000),
                    -1 if silent_hold is None else int(silent_hold * 1000),
                )
                return
            except Exception as exc:  # noqa: BLE001 — any Redis failure
                self._fail(exc)
        _local.settle(booking, answered, silent_hold, answered_hold)

    def renew(self, booking: Booking, hold: float) -> None:
        if not self._broken:
            try:
                self._eval(
                    _RENEW_LUA,
                    [self._key],
                    f"{booking.ident}:{booking.count}",
                    int(hold * 1000),
                    int(2 * max(hold, ANSWERED_HOLD_S) * 1000),
                )
                return
            except Exception as exc:  # noqa: BLE001 — any Redis failure
                self._fail(exc)
        _local.renew(booking, hold)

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
    budget: LocalBudget | RedisBudget,
    want: int,
    hold: float,
    max_wait: float | None = None,
    first: bool = False,
) -> Booking:
    """Book up to ``want`` addresses, waiting for room. Raises ``SweepBusy``
    instead when the wait would be longer than ``max_wait``."""
    while True:
        booking, wait = budget.take(want, hold, first)
        if booking is not None:
            return booking
        if max_wait is not None and wait > max_wait:
            raise SweepBusy(wait)
        await asyncio.sleep(max(wait, 0.05))
