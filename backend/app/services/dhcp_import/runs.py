"""The record of one DHCP import commit, while it runs and after (#6152).

A commit of a few thousand reservations runs for minutes, longer than the
browser's path to the api stays open, and the page had no way to learn how it
ended. Every commit now writes a run record the page can follow, and a commit
asked for with ``background`` runs in the api process without holding its
request open.

The record and the single-flight claim are the DNS sync job's
(:mod:`app.services.dns.sync_job`, #5337), under their own keys: the run as
JSON, expiring a week after its last write, and a claim a heartbeat extends.
A run whose api process died lets its claim lapse and reads ``failed``. The
durable record of what was written stays the audit log.

The claim is on the target group and the set of scopes, so the same import
started twice is refused while the first runs. Imports of different scope
sets are not held back.
"""

from __future__ import annotations

import asyncio
import hashlib
import re
import uuid
from collections.abc import Iterable
from datetime import datetime
from typing import Any

import structlog
from sqlalchemy import event, or_, select
from sqlalchemy.engine import Engine

from app.db import AsyncSessionLocal
from app.services.dns import sync_job as sj

logger = structlog.get_logger(__name__)

ACTIVE_PREFIX = "spatium:dhcp-import:active:"
JOB_PREFIX = "spatium:dhcp-import:run:"
INDEX_KEY = "spatium:dhcp-import:runs"
# Runs the page can list.
KEPT_RUNS = 20

INTERRUPTED = (
    "the api stopped before this import finished, or could not record how it "
    "ended. Scopes it had already written are kept and one it had not finished "
    "was not; run the preview again to see what is left."
)
# How long, and how often, the end of a run is written again while Redis is away.
END_RETRY_S = 5
END_RETRIES = 720

# Seam for the tests, which have their own engine.
session_factory: Any = AsyncSessionLocal


class ImportRunStore(sj.SyncJobStore):
    active_prefix = ACTIVE_PREFIX
    job_prefix = JOB_PREFIX

    def claim_key(self, job: dict[str, Any]) -> str:
        return str(job["claim_key"])

    def stale_error(self, status: str) -> str:
        return INTERRUPTED

    async def save(self, job: dict[str, Any]) -> None:
        await super().save(job)
        # Listed again on every write: a Redis that restarted without its data
        # gets the record back from the next write, and must list it too.
        await self.index(job["job_id"], datetime.fromisoformat(job["created_at"]).timestamp())

    async def index(self, job_id: str, score: float) -> None:
        try:
            await self._client.zadd(INDEX_KEY, {job_id: score})
            await self._client.zremrangebyrank(INDEX_KEY, 0, -KEPT_RUNS - 1)
        except Exception as exc:  # noqa: BLE001
            raise sj.SyncJobStoreUnavailable(str(exc)) from exc

    async def recent(self) -> list[dict[str, Any]]:
        """The last runs, newest first, as :meth:`load_current` reports them."""
        try:
            ids = await self._client.zrevrange(INDEX_KEY, 0, KEPT_RUNS - 1)
        except Exception as exc:  # noqa: BLE001
            raise sj.SyncJobStoreUnavailable(str(exc)) from exc
        out = []
        for job_id in ids:
            job = await self.load_current(str(job_id))
            if job is not None:
                out.append(job)
        return out


def claim_key(group_id: uuid.UUID, scope_keys: Iterable[str]) -> str:
    digest = hashlib.sha256("\n".join(sorted(set(scope_keys))).encode()).hexdigest()[:32]
    return f"{group_id}:{digest}"


class ImportRunBusy(Exception):
    """The same import is already running."""

    def __init__(self, run: dict[str, Any] | None) -> None:
        super().__init__("the same import is already running")
        self.run = run


# Ended runs whose record Redis has not taken yet.
_unwritten: set[asyncio.Task[None]] = set()


class ImportRun:
    """One running commit: its claim, heartbeat and record.

    A store failure after the start is logged and swallowed: the record is how
    the page follows the import, and losing it must not stop the import.
    """

    def __init__(self, store: ImportRunStore, job: dict[str, Any], owner: str) -> None:
        self.store = store
        self.job = job
        self.owner = owner
        self._beat: asyncio.Task[None] | None = None

    @classmethod
    async def start(
        cls,
        *,
        group_id: uuid.UUID,
        source: str,
        scope_keys: list[str],
        reservations_total: int,
        requested_by: str,
    ) -> ImportRun:
        """Claim the import and write its first record.

        Raises :class:`ImportRunBusy` when it already runs, and
        ``SyncJobStoreUnavailable`` when Redis cannot be reached.
        """
        job_id = uuid.uuid4().hex
        key = claim_key(group_id, scope_keys)
        owner = f"{job_id}:{uuid.uuid4().hex}"
        job: dict[str, Any] = {
            "job_id": job_id,
            "claim_key": key,
            "group_id": str(group_id),
            "source": source,
            "requested_by": requested_by,
            "status": sj.RUNNING,
            "created_at": sj.now_iso(),
            "finished_at": None,
            "scopes_total": len(scope_keys),
            "scopes_done": 0,
            "current_scope": None,
            "reservations_total": reservations_total,
            "reservations_done": 0,
            "held_subnets": [],
            "held_zones": [],
            "error": None,
            "result": None,
        }
        store = ImportRunStore()
        try:
            holder = await store.take(key, job_id, owner)
            if holder is not None:
                raise ImportRunBusy(await store.load(sj.claim_job_id(holder)))
            await store.save(job)
        except BaseException:
            await store.release(key, owner)
            await store.aclose()
            raise
        run = cls(store, job, owner)
        run._beat = asyncio.create_task(run._heartbeat())
        return run

    async def _heartbeat(self) -> None:
        while True:
            await asyncio.sleep(sj.HEARTBEAT_S)
            await self.store.extend(self.job["claim_key"], self.owner)

    async def update(self, **fields: Any) -> bool:
        self.job.update(fields)
        try:
            await self.store.save(self.job)
        except sj.SyncJobStoreUnavailable as exc:
            logger.warning("dhcp_import_run_save_failed", error=str(exc))
            return False
        return True

    # ── ImportProgress (``services.dhcp_import.commit``) ──

    async def scope_started(self, index: int, cidr: str) -> None:
        # The scopes before this one have committed and hold nothing now.
        await self.update(scopes_done=index, current_scope=cidr, held_subnets=[], held_zones=[])

    async def holding(self, subnet_id: uuid.UUID, zone_ids: set[Any]) -> None:
        zones = set(self.job["held_zones"]) | {str(z) for z in zone_ids}
        await self.update(held_subnets=[str(subnet_id)], held_zones=sorted(zones))

    async def reservations_written(self, done: int) -> None:
        await self.update(reservations_done=done)

    async def finish(self, result: dict[str, Any]) -> None:
        failed = bool(result.get("total_scopes_failed"))
        await self._end(
            status=sj.COMPLETED_WITH_ERRORS if failed else sj.SUCCEEDED,
            result=result,
        )

    async def fail(self, error: str) -> None:
        await self._end(status=sj.FAILED, error=error)

    async def _end(self, **fields: Any) -> None:
        # The record first: a claim released before it would read as a dead run.
        if await self.update(
            finished_at=sj.now_iso(),
            current_scope=None,
            held_subnets=[],
            held_zones=[],
            **fields,
        ):
            await self._close()
            return
        # Redis is away. Without this a finished import would read, for good,
        # as one the api stopped under. The claim keeps its heartbeat meanwhile.
        task = asyncio.create_task(self._end_later())
        _unwritten.add(task)
        task.add_done_callback(_unwritten.discard)

    async def _end_later(self) -> None:
        for _ in range(END_RETRIES):
            await asyncio.sleep(END_RETRY_S)
            if await self.update():
                break
        await self._close()

    async def _close(self) -> None:
        if self._beat is not None:
            self._beat.cancel()
            await asyncio.gather(self._beat, return_exceptions=True)
        await self.store.release(self.job["claim_key"], self.owner)
        await self.store.aclose()


# ── What a change waiting on the import is told ──────────────────────────────

HELD_DETAIL = (
    "A DHCP import is running, and it holds the subnets and DNS zones it is "
    "writing until it has finished them. This change waited for those rows and "
    "gave up; the database is working. Retry when the import has finished "
    "(DHCP import shows its progress)."
)


async def _any_locked(db: Any, model: Any, ids: list[str]) -> bool:
    wanted = select(model.id).where(model.id.in_([uuid.UUID(i) for i in ids]))
    present = (await db.execute(wanted)).all()
    free = (await db.execute(wanted.with_for_update(skip_locked=True))).all()
    return len(free) < len(present)


@event.listens_for(Engine, "handle_error")
def _note_timed_out_statement(context: Any) -> None:
    """Keep what a timed-out statement was about, so that a change which waited
    on some other row is not told it waited on an import. Runs on errors only."""
    if isinstance(context.original_exception, TimeoutError):
        context.original_exception.statement_values = repr(context.parameters)


_UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")


async def _rows_in_subnets(
    db: Any, ids: list[str], subnets: list[str]
) -> list[tuple[Any, list[str]]]:
    """The address rows and reservations of ``subnets`` that ``ids`` name: an
    address by its own id or its reservation's, a reservation by its own."""
    from app.models.dhcp import DHCPScope, DHCPStaticAssignment  # noqa: PLC0415
    from app.models.ipam import IPAddress  # noqa: PLC0415

    wanted = [uuid.UUID(i) for i in ids]
    held = [uuid.UUID(i) for i in subnets]
    addresses = await db.scalars(
        select(IPAddress.id).where(
            IPAddress.subnet_id.in_(held),
            or_(IPAddress.id.in_(wanted), IPAddress.static_assignment_id.in_(ids)),
        )
    )
    statics = await db.scalars(
        select(DHCPStaticAssignment.id)
        .join(DHCPScope, DHCPScope.id == DHCPStaticAssignment.scope_id)
        .where(DHCPScope.subnet_id.in_(held), DHCPStaticAssignment.id.in_(wanted))
    )
    return [
        (IPAddress, [str(i) for i in addresses]),
        (DHCPStaticAssignment, [str(i) for i in statics]),
    ]


async def _held_detail(values: str) -> str | None:
    from app.models.dns import DNSZone  # noqa: PLC0415
    from app.models.ipam import Subnet  # noqa: PLC0415

    store = ImportRunStore()
    try:
        running = [r for r in await store.recent() if r["status"] == sj.RUNNING]
    finally:
        await store.aclose()
    # Only the rows the timed-out statement named.
    subnets = [i for r in running for i in r.get("held_subnets", []) if i in values]
    zones = [i for r in running for i in r.get("held_zones", []) if i in values]
    held = [i for r in running for i in r.get("held_subnets", [])]
    named = sorted(set(_UUID.findall(values))) if held else []
    if not subnets and not zones and not named:
        return None
    async with session_factory() as db:
        try:
            checks: list[tuple[Any, list[str]]] = [(Subnet, subnets), (DNSZone, zones)]
            if named:
                # A wait on an address or a reservation names no subnet
                # (#6788).
                checks += await _rows_in_subnets(db, named, held)
            for model, ids in checks:
                if ids and await _any_locked(db, model, ids):
                    return HELD_DETAIL
            return None
        finally:
            await db.rollback()


async def import_hold_detail(exc: BaseException) -> str | None:
    """The text for a change that timed out on a row a running import holds, or
    None. Asked only after a timeout: the statement that timed out must name a
    subnet or zone an import reports, or an address or reservation of such a
    subnet, and that row is checked, without waiting, to really be locked, so
    another lock or a database that is away keeps its own answer."""
    values = getattr(exc, "statement_values", "")
    if not values:
        return None
    try:
        return await asyncio.wait_for(_held_detail(values), timeout=5)
    except Exception as err:  # noqa: BLE001 — the generic answer stands
        logger.info("dhcp_import_hold_check_failed", error_class=type(err).__name__)
        return None
