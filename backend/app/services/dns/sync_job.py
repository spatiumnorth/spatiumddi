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
* ``spatium:dns-sync:active:<group id>`` is the group's claim. A group runs
  one sync at a time, whether it was started for one server or for all of
  them: a second start is refused with 409 naming the job that holds it. The
  endpoint takes it as ``<job id>`` for ``QUEUED_TTL_S`` (the wait in the
  queue); the delivery that runs the job swaps it for ``<job id>:<token>`` and
  a heartbeat extends it every ``HEARTBEAT_S`` for ``RUNNING_TTL_S``. The
  heartbeat runs beside the walk, so a single slow zone, or a long zone push
  before the first zone, never lets the claim lapse under a live run; a run
  whose worker died frees the group within ``RUNNING_TTL_S``, and the status
  route then reports it ``failed`` instead of ``running`` forever. A run that
  finds another job holding the claim stops at its next zone, so two walks of
  one group never overlap.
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
# The endpoint's claim covers the wait in the queue; a job not picked up by
# then is reported ``failed`` (and takes the claim again if it does start).
QUEUED_TTL_S = 900
# The running claim only has to outlast a missed heartbeat; a dead run frees
# the group this soon after its last one.
RUNNING_TTL_S = 120
HEARTBEAT_S = 20
JOB_TTL_S = 7 * 24 * 3600
# A failed zone is listed in the end state; a server refusing every zone of a
# 20,000-zone group must not turn the record into megabytes.
MAX_FAILED_ITEMS = 100

# Swap the endpoint's ``<job id>`` claim (or a lapsed one) for this
# delivery's ``<job id>:<token>``; '' when taken, else the holder.
_TAKE = (
    "local v = redis.call('get', KEYS[1]) "
    "if (not v) or v == ARGV[1] then "
    "redis.call('set', KEYS[1], ARGV[2], 'EX', ARGV[3]) return '' end "
    "return v"
)
# Extend our claim; take it back if Redis lost the key (a restart); 0 when
# another job holds it.
_EXTEND = (
    "local v = redis.call('get', KEYS[1]) "
    "if v == ARGV[1] then return redis.call('expire', KEYS[1], ARGV[2]) end "
    "if not v then redis.call('set', KEYS[1], ARGV[1], 'EX', ARGV[2]) return 1 end "
    "return 0"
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


class SyncClaimLost(Exception):
    """Another job holds the group's claim: this run must stop walking."""


def claim_job_id(holder: str) -> str:
    """The job id in a claim value (``<job id>`` or ``<job id>:<token>``)."""
    return holder.split(":", 1)[0]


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
        "total_repaired": 0,
        "error": None,
        "result": None,
    }


class SyncJobStore:
    """One Redis client for the life of the caller; ``aclose()`` it.

    Also the base of the DHCP import's run store
    (:mod:`app.services.dhcp_import.runs`), which sets its own key prefixes.
    """

    active_prefix = ACTIVE_PREFIX
    job_prefix = JOB_PREFIX

    def claim_key(self, job: dict[str, Any]) -> str:
        """What a job's claim is taken on: the group."""
        return str(job["group_id"])

    def stale_error(self, status: str) -> str:
        """Why a job left ``running`` / ``queued`` with no live claim failed."""
        if status == RUNNING:
            return "the worker running this sync stopped before it finished; start the sync again"
        return "no worker picked this sync up; start the sync again"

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
        key = self.active_prefix + str(group_id)
        try:
            if await self._client.set(key, job_id, nx=True, ex=QUEUED_TTL_S):
                return None
            holder = await self._client.get(key)
        except Exception as exc:  # noqa: BLE001
            raise SyncJobStoreUnavailable(str(exc)) from exc
        if holder is None:  # lapsed between the two calls: try once more
            return await self.claim(group_id, job_id)
        return None if claim_job_id(str(holder)) == job_id else claim_job_id(str(holder))

    async def take(self, group_id: uuid.UUID | str, job_id: str, owner: str) -> str | None:
        """Take the group's claim for one delivery of ``job_id`` (``owner`` is
        ``<job id>:<token>``). ``None`` when taken, else the holder's value."""
        try:
            got = await self._client.eval(
                _TAKE, 1, self.active_prefix + str(group_id), job_id, owner, RUNNING_TTL_S
            )
        except Exception as exc:  # noqa: BLE001
            raise SyncJobStoreUnavailable(str(exc)) from exc
        return None if not got else str(got)

    async def extend(self, group_id: uuid.UUID | str, owner: str) -> bool | None:
        """Extend ``owner``'s claim. False when another job holds it; None when
        Redis could not be asked (retried on the next beat)."""
        try:
            got = await self._client.eval(
                _EXTEND, 1, self.active_prefix + str(group_id), owner, RUNNING_TTL_S
            )
        except Exception as exc:  # noqa: BLE001 — retried on the next beat
            logger.warning("dns_sync_claim_extend_failed", error=str(exc))
            return None
        return bool(got)

    async def release(self, group_id: uuid.UUID | str, owner: str) -> None:
        try:
            await self._client.eval(_RELEASE_IF_OWNER, 1, self.active_prefix + str(group_id), owner)
        except Exception as exc:  # noqa: BLE001 — lapses on its own TTL
            logger.warning("dns_sync_claim_release_failed", error=str(exc))

    async def holder(self, group_id: uuid.UUID | str) -> str | None:
        """The job id holding the group's claim, or None."""
        try:
            value = await self._client.get(self.active_prefix + str(group_id))
        except Exception as exc:  # noqa: BLE001
            raise SyncJobStoreUnavailable(str(exc)) from exc
        return claim_job_id(str(value)) if value else None

    async def load_current(self, job_id: str) -> dict[str, Any] | None:
        """The job as the status route reports it.

        A job left ``running`` (or ``queued``) whose group claim no longer
        names it has no live run behind it: its worker died, or no worker
        picked it up in time. It is reported ``failed`` rather than
        ``running`` forever. Read-only: if the message does start later, it
        takes the claim again and the record moves on.
        """
        job = await self.load(job_id)
        if job is None or job.get("status") not in (QUEUED, RUNNING):
            return job
        if await self.holder(self.claim_key(job)) == job_id:
            return job
        stale = dict(job)
        stale["status"] = FAILED
        stale["error"] = self.stale_error(job["status"])
        return stale

    async def save(self, job: dict[str, Any]) -> None:
        try:
            await self._client.set(self.job_prefix + job["job_id"], json.dumps(job), ex=JOB_TTL_S)
        except Exception as exc:  # noqa: BLE001
            raise SyncJobStoreUnavailable(str(exc)) from exc

    async def load(self, job_id: str) -> dict[str, Any] | None:
        try:
            raw = await self._client.get(self.job_prefix + job_id)
        except Exception as exc:  # noqa: BLE001
            raise SyncJobStoreUnavailable(str(exc)) from exc
        if raw is None:
            return None
        loaded = json.loads(raw)
        return loaded if isinstance(loaded, dict) else None

    async def active(self, group_id: uuid.UUID | str) -> dict[str, Any] | None:
        """The group's running job, or None."""
        holder = await self.holder(group_id)
        return await self.load(holder) if holder else None
