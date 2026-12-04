"""Job record + single-flight claim for the DNS server / group sync (#5337).

``POST …/sync-from-server`` and ``POST …/sync-with-servers`` used to walk
every zone inside the request, in one transaction. They now start a Celery
task (``app.tasks.dns_sync_job``) and answer 202 with a job id. This module
is the shared state between the endpoint, the task and the status route:

* ``spatium:dns-sync:job:<job id>`` holds the job as JSON (status, progress,
  end state). The task rewrites it after every zone; it expires a week after
  the last write. Redis is the store, as it is for the task single-flight
  guard (:mod:`app.core.task_lock`) and the pull-leases claim: a sync is an
  operator-started repair, and its durable record is the audit log, which the
  endpoint writes before it enqueues and the task writes again at the end.
* ``spatium:dns-sync:active:<group id>`` holds the id of the group's running
  job. A group runs one sync at a time, whether it was started for one server
  or for all of them: a second start is refused with 409 naming that job.
  The task renews the claim after every zone, so one whose worker died frees
  the group within ``ACTIVE_TTL_S``.
"""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime
from typing import Any

import structlog

from app.config import settings
from app.core.redis_client import make_async_redis

logger = structlog.get_logger(__name__)

ACTIVE_PREFIX = "spatium:dns-sync:active:"
JOB_PREFIX = "spatium:dns-sync:job:"
# Longer than the slowest single step (one provider zone listing), shorter
# than an operator will wait on a worker that is gone.
ACTIVE_TTL_S = 300
JOB_TTL_S = 7 * 24 * 3600
# A failed zone is listed in the end state; a server refusing every zone of a
# 20,000-zone group must not turn the record into megabytes.
MAX_FAILED_ITEMS = 100

_REFRESH_IF_OWNER = (
    "if redis.call('get', KEYS[1]) == ARGV[1] then "
    "return redis.call('expire', KEYS[1], ARGV[2]) end return 0"
)
_RELEASE_IF_OWNER = (
    "if redis.call('get', KEYS[1]) == ARGV[1] then return redis.call('del', KEYS[1]) end return 0"
)

QUEUED = "queued"
RUNNING = "running"
SUCCEEDED = "succeeded"
# Finished, but a zone or a server failed (the same cases the audit row
# reports as ``error``).
COMPLETED_WITH_ERRORS = "completed_with_errors"
FAILED = "failed"
FINISHED_STATES = frozenset({SUCCEEDED, COMPLETED_WITH_ERRORS, FAILED})


class SyncJobStoreUnavailable(Exception):
    """Redis could not be reached; a sync cannot be started or followed."""


def now_iso() -> str:
    return datetime.now(UTC).isoformat()


def new_job(
    *,
    group_id: uuid.UUID,
    server_id: uuid.UUID | None,
    import_new_zones: bool,
    requested_by: str,
) -> dict[str, Any]:
    """The record of a job that has been accepted and not yet picked up."""
    return {
        "job_id": uuid.uuid4().hex,
        "kind": "server" if server_id is not None else "group",
        "group_id": str(group_id),
        "server_id": str(server_id) if server_id is not None else None,
        "import_new_zones": import_new_zones,
        "requested_by": requested_by,
        "status": QUEUED,
        "created_at": now_iso(),
        "started_at": None,
        "finished_at": None,
        "servers_total": 0,
        "servers_done": 0,
        "current_server": None,
        "zones_total": 0,
        "zones_done": 0,
        "zones_failed": 0,
        "total_imported": 0,
        "total_pushed": 0,
        "total_queued": 0,
        "total_push_errors": 0,
        "error": None,
        "result": None,
    }


class SyncJobStore:
    """One Redis client for the life of the caller; ``aclose()`` it."""

    def __init__(self) -> None:
        self._client: Any = make_async_redis(
            settings.redis_url,
            socket_connect_timeout=2.0,
            socket_timeout=5.0,
            decode_responses=True,
        )

    async def aclose(self) -> None:
        try:
            await self._client.aclose()
        except Exception:  # noqa: BLE001 — closing a client we are done with
            pass

    async def claim(self, group_id: uuid.UUID | str, job_id: str) -> str | None:
        """Take the group's claim for ``job_id``.

        Returns ``None`` when ``job_id`` holds it (freshly taken, or already
        its own: a redelivered task), else the id of the job that does.
        """
        key = ACTIVE_PREFIX + str(group_id)
        try:
            if await self._client.set(key, job_id, nx=True, ex=ACTIVE_TTL_S):
                return None
            holder = await self._client.get(key)
        except Exception as exc:  # noqa: BLE001
            raise SyncJobStoreUnavailable(str(exc)) from exc
        if holder is None:  # lapsed between the two calls: try once more
            return await self.claim(group_id, job_id)
        return None if holder == job_id else str(holder)

    async def refresh(self, group_id: uuid.UUID | str, job_id: str) -> None:
        try:
            await self._client.eval(
                _REFRESH_IF_OWNER, 1, ACTIVE_PREFIX + str(group_id), job_id, ACTIVE_TTL_S
            )
        except Exception as exc:  # noqa: BLE001 — retried on the next zone
            logger.warning("dns_sync_claim_refresh_failed", error=str(exc))

    async def release(self, group_id: uuid.UUID | str, job_id: str) -> None:
        try:
            await self._client.eval(_RELEASE_IF_OWNER, 1, ACTIVE_PREFIX + str(group_id), job_id)
        except Exception as exc:  # noqa: BLE001 — lapses on its own TTL
            logger.warning("dns_sync_claim_release_failed", error=str(exc))

    async def save(self, job: dict[str, Any]) -> None:
        try:
            await self._client.set(JOB_PREFIX + job["job_id"], json.dumps(job), ex=JOB_TTL_S)
        except Exception as exc:  # noqa: BLE001
            raise SyncJobStoreUnavailable(str(exc)) from exc

    async def load(self, job_id: str) -> dict[str, Any] | None:
        try:
            raw = await self._client.get(JOB_PREFIX + job_id)
        except Exception as exc:  # noqa: BLE001
            raise SyncJobStoreUnavailable(str(exc)) from exc
        if raw is None:
            return None
        loaded = json.loads(raw)
        return loaded if isinstance(loaded, dict) else None

    async def active(self, group_id: uuid.UUID | str) -> dict[str, Any] | None:
        """The group's running job, or None."""
        try:
            holder = await self._client.get(ACTIVE_PREFIX + str(group_id))
        except Exception as exc:  # noqa: BLE001
            raise SyncJobStoreUnavailable(str(exc)) from exc
        return await self.load(str(holder)) if holder else None
