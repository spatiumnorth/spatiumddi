"""No write is lost when the Redis master is moved on purpose (#7033).

The rolling upgrade moves the master off a node before it drains it (#2815,
``services/upgrades/redis_master.py``), and a demote off the members it
removes (#1860, ``services/appliance/redis_handoff.py``). Both ask a Sentinel
for the failover while the old master is well. A Sentinel promotes a copy and
leaves the old master as it is: only ten seconds later do the Sentinels make a
copy of it too. Until then everybody who was connected to it went on with it,
got an ``OK`` for every write, and lost it. On three nodes that was every
background job and every lock of about eleven seconds, in each move.

So both moves go through a :class:`WriteHold`:

1. ``hold()`` just before the request. Writes on the old master wait
   (``CLIENT PAUSE ... WRITE``) and are not confirmed, and its copies get the
   last of what was.
2. ``finish()`` after it. Once the Sentinels send clients to the new master,
   the old one is told to follow it, with the commands that they would send
   themselves (``sentinelSendSlaveOf`` in ``sentinel.c``). The writes that
   waited fail, so their senders know, and the next try goes to the new master.
3. ``release()`` instead, when no Sentinel would do it.

**The pause ends by itself**, so a process that dies half way stops nobody
for longer than ``PAUSE_MS``. It is short because the Sentinels need the old
master too: they ``PUBLISH`` on it every two seconds, which waits like any
write, on the connection they ``PING`` it with. With a pause of 15 seconds
they took it for gone after ten and promoted another copy unasked (measured
with Redis 8.10.2). They wait for ``down-after-milliseconds`` first, 5 seconds
in our chart, and the pause is never longer than four fifths of that. Once one
of them names the new master they no longer count on the old one, and the pause
is renewed until that one is told.

**The old master is told only when the new one is certain**: every Sentinel
that answers sends clients there, they are a majority of all, and it says
itself that it is the master. Told too early, the old one would follow a pod
that still follows it, and there would be no master at all. The Sentinels
would mend that too, but in half a minute.

Nothing here raises, and nothing here decides about the move. Where the
master can not be paused or told, it is moved as it was before #7033.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from typing import Any

import redis
import structlog
from redis.backoff import NoBackoff
from redis.retry import Retry

from app.config import settings
from app.core.redis_client import _parse_sentinel_url

logger = structlog.get_logger(__name__)

#: How long a write waits at most when nothing comes of the move, see above.
PAUSE_MS = 4000
#: The Sentinel that was asked still sends clients to the old master until the
#: other copies follow the new one, for about a second. A client that is
#: disconnected before that comes back to the old one. For no longer than
#: this: a copy that has to fetch everything needs its time.
SETTLE_S = 5.0
POLL_S = 0.2
_TIMEOUT_S = 2.0

Address = tuple[str, int]


def _client(host: str, port: int, password: str | None) -> Any:
    """One try: redis-py's own retries take minutes on a node that is gone."""
    return redis.Redis(
        host=host,
        port=port,
        password=password or None,
        socket_connect_timeout=_TIMEOUT_S,
        socket_timeout=_TIMEOUT_S,
        retry=Retry(NoBackoff(), 0),
        decode_responses=True,
    )


class WriteHold:
    """The writes of the Redis master ``name`` behind the Sentinels of ``url``,
    held for one failover. Blocking: call it in a thread."""

    def __init__(
        self,
        url: str,
        name: str,
        *,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        hosts, _db, self._password = _parse_sentinel_url(url)
        sentinel_password = settings.redis_sentinel_password or self._password
        self._sentinels = {at: _client(*at, sentinel_password) for at in hosts}
        self._majority = len(hosts) // 2 + 1
        self._pause_ms = PAUSE_MS
        self._name = name
        self._sleep = sleep
        self._clock = clock
        self._old: Any = None
        self._address: Address | None = None

    @property
    def answering(self) -> list[Address]:
        """The Sentinels to ask for the failover. While one that is gone is
        asked first, the pause runs out."""
        return list(self._sentinels)

    def hold(self, host: str) -> bool:
        """Pause the writes on the master at ``host`` and wait for its copies."""
        address = next((a for a in self._named() if a[0] == host), None)
        if address is None:
            return False  # it has moved already
        self._address, self._old = address, _client(*address, self._password)
        try:
            self._pause()
            self._wait_for_the_copies()
        except (redis.RedisError, OSError) as exc:
            logger.warning("redis_hold_failed", master=host, error=repr(exc))
            self.release()
            return False
        return True

    def finish(self, timeout_s: float) -> bool:
        """Wait for the new master, and make the old one its copy: True once it
        is. False when nothing came of the failover in ``timeout_s``, or when
        the old one could not be told within ``2 * SETTLE_S`` of it."""
        if self._old is None:
            return False
        until, error = self._clock() + timeout_s, ""
        since: float | None = None
        while True:
            named, now = self._named(), self._clock()
            new = [a for a in named if a != self._address]
            if new and since is None:
                since, until = now, now + 2 * SETTLE_S
            try:
                if new and since is not None:
                    self._pause()  # what it confirms from here on is lost
                    settled = len(set(named)) == 1 or now - since >= SETTLE_S
                    address = max(new, key=new.count)
                    if settled and new.count(address) >= self._majority and self._tell(address):
                        return True
            except (redis.RedisError, OSError) as exc:
                error = repr(exc)
            if now >= until or not self._sentinels:
                break
            self._sleep(POLL_S)
        if since is None:
            self.release()
        else:
            logger.warning("redis_hold_not_told", old=self._address, named=named, error=error)
        return False

    def release(self) -> None:
        """Nothing comes of the move: the writes go on where they were."""
        old, self._old = self._old, None
        if old is None:
            return
        try:
            old.execute_command("CLIENT UNPAUSE")
        except (redis.RedisError, OSError) as exc:
            logger.warning("redis_hold_not_released", master=self._address, error=repr(exc))

    def _named(self) -> list[Address]:
        """Where each Sentinel that answers sends the clients: redis-py goes by
        ``SENTINEL MASTERS``. (``GET-MASTER-ADDR-BY-NAME`` names the new master
        a second sooner, #2870.) One that does not answer is not asked again:
        on a node that is gone it costs the timeout every time."""
        out: list[Address] = []
        for at, sentinel in list(self._sentinels.items()):
            try:
                state = sentinel.sentinel_masters().get(self._name)
            except (redis.RedisError, OSError):
                del self._sentinels[at]
                continue
            if state:
                missed_after = int(state["down-after-milliseconds"])
                self._pause_ms = min(self._pause_ms, missed_after * 4 // 5)
                out.append((str(state["ip"]), int(state["port"])))
        return out

    def _pause(self) -> None:
        self._old.execute_command("CLIENT PAUSE", self._pause_ms, "WRITE")

    def _wait_for_the_copies(self) -> None:
        """They say once a second how far they are. The other half of the pause
        is for the failover."""
        deadline = self._clock() + self._pause_ms / 2000
        upto: int | None = None
        while True:
            info = self._old.info("replication")
            upto = int(info["master_repl_offset"]) if upto is None else upto
            copies = [v for k, v in info.items() if k[:5] == "slave" and k[5:].isdigit()]
            # One that has been silent for seconds (``lag``) will not catch up.
            alive = [c for c in copies if c["state"] == "online" and int(c["lag"]) < 3]
            behind = [c for c in alive if int(c["offset"]) < upto]
            if not behind:
                return
            if self._clock() >= deadline:
                logger.warning("redis_hold_copies_behind", upto=upto, behind=behind)
                return
            self._sleep(POLL_S / 4)

    def _tell(self, address: Address) -> bool:
        if _client(*address, self._password).role()[0] != "master":
            return False
        if self._old.role()[0] == "master":  # else the Sentinels were quicker
            with self._old.pipeline(transaction=True) as told:
                told.execute_command("REPLICAOF", *address)
                told.execute_command("CONFIG REWRITE")
                told.execute_command("CLIENT KILL", "TYPE", "normal")
                told.execute_command("CLIENT KILL", "TYPE", "pubsub")
                followed = told.execute(raise_on_error=False)[0]
            if isinstance(followed, Exception):
                raise followed
        logger.info("redis_hold_finished", old=self._address, new=address)
        self.release()
        return True
