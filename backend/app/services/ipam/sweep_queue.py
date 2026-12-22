"""Which scheduled discovery sweeps are on the queue or running (#6123).

A sweep can now take minutes, waiting for the neighbour budget. Queueing every
due subnet each minute would then pile copies onto the broker and fill every
worker slot with sleeping sweeps, so the dispatcher keeps at most
``MAX_OUTSTANDING`` at a time, oldest due first. Sweeps an operator asks for are
not counted.

Advisory: with Redis unreachable nothing is remembered, and nothing fails.
"""

from __future__ import annotations

import time
from typing import Any

import structlog

from app.config import settings
from app.core.redis_client import make_sync_redis

logger = structlog.get_logger(__name__)

# Two, so a worker's other slots stay free for everything else on its queues.
MAX_OUTSTANDING = 2
# A claim nobody renews (the message was lost) lapses after this.
CLAIM_TTL_S = 1800
# A subnet whose sweep raised is left alone this long, so it cannot hold a
# place every minute and starve the others.
FAILED_COOLDOWN_S = 600

PREFIX = "spatium:ipam-sweep:"


class SweepQueue:
    def __init__(self) -> None:
        self._outstanding = f"{PREFIX}outstanding"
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
            client.zremrangebyscore(self._outstanding, "-inf", time.time())
            return max(0, MAX_OUTSTANDING - int(client.zcard(self._outstanding)))
        except Exception as exc:  # noqa: BLE001 — any Redis failure
            logger.warning("ipam.discovery.queue_unavailable", error=str(exc))
            return MAX_OUTSTANDING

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

    def claim(self, subnet_id: str) -> None:
        """Take, or renew, a place."""
        try:
            client = self._redis()
            client.zadd(self._outstanding, {subnet_id: time.time() + CLAIM_TTL_S})
            client.expire(self._outstanding, CLAIM_TTL_S)
        except Exception as exc:  # noqa: BLE001 — any Redis failure
            logger.debug("ipam.discovery.queue_unavailable", error=str(exc))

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


__all__ = ["CLAIM_TTL_S", "MAX_OUTSTANDING", "SweepQueue"]
