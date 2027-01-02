"""Pull leases from a DHCP server and reconcile into SpatiumDDI's DB.

Today this path is exercised by the Windows DHCP driver (WinRM +
PowerShell), but the shape is driver-agnostic: any driver
that implements ``get_leases`` can plug in.

**Semantics — set-reconcile (upsert + absence-delete):**

 * Upsert one ``DHCPLease`` row per ``(server_id, ip_address)`` seen on
   the wire. New rows are marked ``state="active"``; existing active
   rows have ``expires_at`` / ``hostname`` / ``mac_address`` refreshed.
   ``last_seen_at`` is a sighting of the client, not of the lease on the
   server: it moves only for a new lease, a new client or an expiry the
   server has rewritten, which is a renewal (#6155).
 * Mirror each active lease into IPAM as an ``IPAddress`` row with
   ``status="dhcp"`` and ``auto_from_lease=True`` — but only if the
   lease IP falls within a known ``Subnet.network``. IPs outside any
   managed subnet are tracked as leases but not mirrored.
 * **Any active lease we previously tracked for this server that did
   NOT appear in the wire response is gone from the DHCP server** —
   an admin deleted it, or it was released + cleaned up on the server
   before we polled. Delete the ``DHCPLease`` row and, if we created
   the IPAM mirror (``auto_from_lease=True``), drop that too — first
   revoking any DDNS records the mirror published, so a vanished lease
   doesn't leave an orphaned A/PTR behind (#482). The driver's
   ``get_leases`` is the ground truth; absence means deleted, **except**
   for a wholly-empty wire response: an empty list is indistinguishable
   from a transient driver hiccup, so the zero-wire floor guard (#482)
   skips the absence-delete for that poll and lets the time-based
   ``dhcp_lease_cleanup`` expiry sweep reclaim genuinely-removed leases.

The time-based ``dhcp_lease_cleanup`` sweep continues to handle leases
that drift past ``expires_at`` without being polled (e.g., between
polls, or when lease pull is disabled). The two mechanisms overlap
harmlessly: expiry sweeps anything the pull missed, pull deletes
anything the sweep hasn't seen yet.

**Phase 1 — topology**, for drivers that also implement ``get_scopes``
(only ``windows_dhcp`` today): the server's scopes, pools and
reservations are reconciled the same way, by diff-merge — see
``_upsert_scope``. Reservations are matched on MAC so they keep their
row id across polls, which is what lets an ``ip_address`` mirror
back-link to one and stay valid (#620). Absence still means deleted,
under the same floor guards (``_absence_delete_ok``).

The same phase records what the server holds and its Windows failover
relationships (#1110, ``services.dhcp.windows_failover``). When more than
one Windows member of the group holds a scope, only ONE of them — the
scope's reconcile owner — imports its view of it; the others report and are
compared against it. Failover partners do not sync configuration, so two
holders routinely disagree, and each merging its own view undid the other
on every poll.

Per CLAUDE.md non-negotiable #9, the whole operation is idempotent: a
second run over the same wire state is a no-op (the dedup key is
``(server_id, ip_address)`` and all updates are set-to-observed).
"""

from __future__ import annotations

import asyncio
import ipaddress
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any

import structlog
from sqlalchemy import func, select, text, update
from sqlalchemy import inspect as sa_inspect
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm.attributes import set_committed_value

from app.config import settings
from app.core.dns_names import (
    reported_reservation_name,
    sanitize_hostname,
    sanitize_hostname_keep_case,
)
from app.core.redis_client import ANSWER_TIMEOUT_SECONDS, make_async_redis
from app.drivers.dhcp import get_driver, is_agentless
from app.models.audit import AuditLog
from app.models.dhcp import (
    DHCPLease,
    DHCPPool,
    DHCPScope,
    DHCPServer,
    DHCPServerGroup,
    DHCPStaticAssignment,
)
from app.models.ipam import IPAddress, IPSpace, Subnet
from app.services.dhcp.ipam_mirror import (
    discovered_rows_a_lease_may_take,
    insert_ipam_mirror_row,
    lease_hostname_suppressed_subnets,
)
from app.services.dhcp.lease_cleanup import purge_lease
from app.services.dhcp.lease_history import RecordedLeaseEnds
from app.services.dhcp.normalize import norm_ip, norm_mac
from app.services.dhcp.static_ipam import (
    exchange_mirror_rows,
    lock_reservation_rows,
    remove_ipam_for_gone_statics,
    upsert_ipam_for_static,
)
from app.services.dhcp.subnet_choice import choose_group_subnet
from app.services.dhcp.windows_failover import (
    GroupObservations,
    Verdict,
    canonical_cidr,
    classify_serving,
    load_group_observations,
    reconcile_owner,
    record_failover_observation,
    record_scope_observation,
)
from app.services.dhcp.windows_write_mark import WriteMark, read_write_mark, written_since
from app.services.ipam.discovery import record_mac_observation
from app.services.ipam.utilization import recount_subnets_and_blocks
from app.services.lock_order import (
    lock_lease_rows,
    lock_mirror_rows,
    lock_reservation_gate,
    lock_scope_gates,
    lock_zone_rows,
    lock_zones_for_addresses,
    zone_ids_for_addresses,
)

# #6155 — two reads of one lease's expiry closer than this are the same expiry.
_EXPIRY_JITTER = timedelta(seconds=1)


def _expiry_shows_renewal(held: datetime | None, wire: datetime | None, now: datetime) -> bool:
    """Has the server granted this known lease again since the last poll? (#6155)

    An agentless server gives no start time. Its expiry stays the same from
    poll to poll and is rewritten when the client renews. It normally moves
    forward. It moves back on the first renewal after the scope's lease time
    was shortened, so an earlier expiry counts too while it is still ahead.
    No expiry (a Windows reservation) says nothing, and so does one that
    appears on a lease that had none (the reservation was removed).
    """
    if held is None or wire is None:
        return False
    # The unlimited lease is ``infinity`` in the database, which reads back naive.
    held = held if held.tzinfo else held.replace(tzinfo=UTC)
    return wire - held > _EXPIRY_JITTER or (held - wire > _EXPIRY_JITTER and wire > now)


def _sighting_time(expires_at: datetime | None, now: datetime) -> datetime:
    """When to date a sighting made by this poll: now, but no later than the
    lease's expiry. Windows lists an expired lease until it cleans up."""
    return now if expires_at is None else min(now, expires_at)


async def _refresh_lease_owned_row(
    db: AsyncSession,
    row: IPAddress,
    lease: dict[str, Any],
    mac: str | None,
    seen: datetime,
    *,
    sighted: bool,
    write_hostname: bool = True,
) -> None:
    """Refresh an auto-from-lease mirror row from the wire lease.

    ``write_hostname=False`` (scope not set to ``on_lease``, #2269) leaves the
    row's hostname alone.

    A changed MAC is written to ``ip_mac_history`` like a direct edit's (#5007),
    and so is a renewal (``sighted``). A steady-state sweep writes neither.
    ``seen`` is the lease's sighting: the row and its history never go back to
    it from a later one (#6155).
    """
    mac_changed = (row.mac_address or "").lower() != str(mac or "").lower()
    row.mac_address = mac
    if mac_changed or sighted:
        await record_mac_observation(db, row.id, mac, source="dhcp_lease", seen_at=seen)
    if write_hostname and lease.get("hostname"):
        row.hostname = lease.get("hostname")
    if row.last_seen_at is None or seen > row.last_seen_at:
        row.last_seen_at = seen
        row.last_seen_method = "dhcp"


logger = structlog.get_logger(__name__)


@dataclass
class PullLeasesResult:
    server_leases: int = 0  # count returned by the driver
    imported: int = 0  # new DHCPLease rows inserted
    refreshed: int = 0  # existing DHCPLease rows updated in place
    removed: int = 0  # DHCPLease rows dropped because they vanished from the wire
    ipam_created: int = 0  # new IPAddress rows mirrored
    ipam_refreshed: int = 0  # existing auto_from_lease rows bumped
    ipam_revoked: int = 0  # auto_from_lease IPAddress rows deleted alongside removed leases
    out_of_scope: int = 0  # leases whose IP isn't in any subnet
    # Topology counters (populated when the driver supports get_scopes).
    scopes_imported: int = 0  # new DHCPScope rows added
    scopes_refreshed: int = 0  # existing DHCPScope rows updated in place
    scopes_skipped_no_subnet: int = 0  # scope CIDR not tracked in IPAM — skipped
    pools_synced: int = 0  # DHCPPool rows created or changed by the import
    statics_synced: int = 0  # DHCPStaticAssignment rows created or changed
    pools_removed: int = 0  # DHCPPool rows gone from the wire
    statics_removed: int = 0  # DHCPStaticAssignment rows gone from the wire
    # #6025 — addresses of gone (or moved) reservations kept because something
    # hangs off them: DNS aliases, device records.
    addresses_kept: list[str] = field(default_factory=list)
    # #1110 — scopes this server also holds but whose import belongs to
    # another member of the group (see ``windows_failover.reconcile_owner``).
    scopes_deferred: int = 0
    errors: list[str] = field(default_factory=list)
    # #1110 — conditions worth telling an operator that are not a failure of
    # THIS poll: two Windows members serving a scope uncoordinated, failover
    # partners whose configuration has drifted, a failover read that was
    # denied. Persistent by nature, so unlike ``errors`` they do not by
    # themselves make the scheduled pull write an audit row every tick; the
    # group and scope views show the same state from the stored observations.
    warnings: list[str] = field(default_factory=list)
    # #428 — DNS group ids whose zones received a DDNS record this pull;
    # the caller publishes an agent wake for them AFTER its commit so the
    # records converge instantly instead of on the agent's safety tick.
    dns_wake_group_ids: set[str] = field(default_factory=set)
    # #2262 — another pull of this server (the scheduled task or a manual
    # Sync) holds its lock, so this one did nothing. Not an error: the other
    # pull is doing the work.
    busy: bool = False
    # #7443 — busy because SpatiumDDI wrote to the server while it was read.
    server_written: bool = False
    # #2262 — surplus ``dhcp_lease`` rows for one address deleted by this pull
    # (left behind by overlapping pulls before they were serialised).
    duplicates_removed: int = 0
    # #3345 — subnets whose mirror rows this pull created or removed, for the
    # one recount at the end (``pull_leases_from_server``, or its caller). The
    # topology merge's reservation mirrors land here too (#3354).
    touched_subnet_ids: set[Any] = field(default_factory=set)
    # #6480 — what this pull writes on the server's own row, written as its
    # last statement (``_write_server_values``), never where it is decided.
    server_values: dict[str, Any] = field(default_factory=dict)


# Ids or addresses per lock statement; asyncpg refuses more than 32,767 binds.
_LOCK_CHUNK = 1000

# #2262 — namespace for the per-server lease-pull advisory lock. The second key
# is hashtext(server_id); this int keeps the keyspace apart from the other
# two-int advisory locks in the app.
_PULL_LOCK_NS = 0x2262_D4C9


async def _try_lock_server(db: AsyncSession, server: DHCPServer) -> bool:
    """Take the per-server pull lock for the rest of the caller's transaction.

    Transaction-scoped, so it is released by the caller's COMMIT (or
    ROLLBACK): exactly when this pull's writes become visible to the next
    one. The scheduled task and ``POST /dhcp/servers/{id}/sync-leases`` both
    come through here, so they serialise against each other as well as
    against themselves.
    """
    return bool(
        await db.scalar(
            text("SELECT pg_try_advisory_xact_lock(:ns, hashtext(:sid))"),
            {"ns": _PULL_LOCK_NS, "sid": str(server.id)},
        )
    )


# #4776 — the pass-wide claim. The advisory lock above is transaction-scoped
# and the scheduled pass commits before its WinRM reads, so it covers only the
# write phase; this Redis key covers the whole pass, reads included, so a
# second pass of a server still being read answers "busy" instead of tying up
# another worker process for the length of an unreachable host's timeouts.
_PASS_CLAIM_PREFIX = "dhcp:pull_leases:pass:"
# A claim lives for _CLAIM_TTL_MS and its holder renews it every
# _CLAIM_RENEW_S while the pass runs (the WinRM reads run in threads, so the
# event loop stays free to renew). A worker killed mid-pass stops renewing, so
# its claim lapses within a minute instead of wedging the pull for the whole
# worst-case length of a pass.
_CLAIM_TTL_MS = 60_000
_CLAIM_RENEW_S = 20.0
_PASS_CLAIM_CONNECT_TIMEOUT = 2.0
_RELEASE_IF_OWNER = (
    "if redis.call('get', KEYS[1]) == ARGV[1] then return redis.call('del', KEYS[1]) end return 0"
)
_RENEW_IF_OWNER = (
    "if redis.call('get', KEYS[1]) == ARGV[1] then "
    "return redis.call('pexpire', KEYS[1], ARGV[2]) end return 0"
)
# token -> the task renewing that claim; cancelled by ``_release_key``.
_RENEWERS: dict[str, asyncio.Task[None]] = {}


async def _renew_loop(key: str, token: str) -> None:
    while True:
        await asyncio.sleep(_CLAIM_RENEW_S)
        client: Any = None
        try:
            client = make_async_redis(
                settings.redis_url,
                socket_connect_timeout=_PASS_CLAIM_CONNECT_TIMEOUT,
                socket_timeout=ANSWER_TIMEOUT_SECONDS,
            )
            kept = await client.eval(_RENEW_IF_OWNER, 1, key, token, _CLAIM_TTL_MS)
            if not kept:
                # Lapsed or taken over: nothing left to renew.
                logger.warning("dhcp_pull_leases_claim_lost", key=key)
                return
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 — retried next tick; the TTL bounds it
            logger.warning("dhcp_pull_leases_claim_renew_failed", key=key, error=str(exc))
        finally:
            if client is not None:
                try:
                    await client.aclose()
                except Exception:  # noqa: BLE001 — closing a client we are done with
                    pass


async def _claim_key(key: str) -> tuple[bool, str | None]:
    """Take ``key``: ``(claimed, token)``, renewed until ``_release_key``.

    ``claimed`` False means another holder has it. Redis unreachable returns
    ``(True, None)``: the write-phase advisory lock still keeps the writes
    serial, and a Redis outage must not stop the pull.
    """
    token = uuid.uuid4().hex
    client: Any = None
    try:
        client = make_async_redis(
            settings.redis_url,
            socket_connect_timeout=_PASS_CLAIM_CONNECT_TIMEOUT,
            socket_timeout=ANSWER_TIMEOUT_SECONDS,
        )
        got = await client.set(key, token, nx=True, px=_CLAIM_TTL_MS)
    except Exception as exc:  # noqa: BLE001 — fail open, see the docstring
        logger.warning("dhcp_pull_leases_claim_unavailable", error=str(exc))
        return True, None
    finally:
        if client is not None:
            try:
                await client.aclose()
            except Exception:  # noqa: BLE001 — closing a client we are done with
                pass
    if not got:
        return False, None
    _RENEWERS[token] = asyncio.create_task(_renew_loop(key, token))
    return True, token


async def _release_key(key: str, token: str | None) -> None:
    if token is None:
        return
    renewer = _RENEWERS.pop(token, None)
    if renewer is not None:
        renewer.cancel()
    client: Any = None
    try:
        client = make_async_redis(
            settings.redis_url,
            socket_connect_timeout=_PASS_CLAIM_CONNECT_TIMEOUT,
            socket_timeout=ANSWER_TIMEOUT_SECONDS,
        )
        await client.eval(_RELEASE_IF_OWNER, 1, key, token)
    except Exception as exc:  # noqa: BLE001 — the TTL expires it
        logger.warning("dhcp_pull_leases_claim_release_failed", error=str(exc))
    finally:
        if client is not None:
            try:
                await client.aclose()
            except Exception:  # noqa: BLE001 — closing a client we are done with
                pass


async def _claim_pass(server_id: Any) -> tuple[bool, str | None]:
    return await _claim_key(_PASS_CLAIM_PREFIX + str(server_id))


async def _release_pass(server_id: Any, token: str | None) -> None:
    await _release_key(_PASS_CLAIM_PREFIX + str(server_id), token)


@dataclass
class WireRead:
    """What one server's driver answered, read with no database involved (#5008).

    ``snapshot_at`` is the database clock taken BEFORE the reads (#620): the
    reconcile must not act on a row an operator edited after it. ``error`` is
    set when the read could not run at all (no such driver, or it timed out).
    """

    snapshot_at: datetime
    read_driver: str
    scopes: list[dict[str, Any]] = field(default_factory=list)
    scopes_ok: bool = True
    failover: dict[str, Any] | None = None
    leases: list[dict[str, Any]] = field(default_factory=list)
    lease_error: Exception | None = None
    errors: list[str] = field(default_factory=list)
    fatal: bool = False
    # #7443 — taken before the reads. Without it nothing may be written.
    write_mark: WriteMark | None = None


@dataclass
class _MergeGuard:
    """The savepoint a merge runs in, so that it can be taken back (#7443)."""

    mark: WriteMark | None = None
    savepoint: Any = None

    async def settle(self, db: AsyncSession) -> bool:
        """Keep the merge, or take it back when a write overlapped it."""
        if self.savepoint is None or self.mark is None:
            return True
        # A write that began after the read, a delete for one (#6657), may
        # have committed while the merge ran.
        if await written_since(db, self.mark):
            await self.savepoint.rollback()
            return False
        await self.savepoint.commit()
        return True


def _server_written(server_id: Any) -> PullLeasesResult:
    logger.info("dhcp_pull_leases_server_being_written", server=str(server_id))
    return PullLeasesResult(busy=True, server_written=True)


async def read_wire(server: DHCPServer, snapshot_at: datetime, *, apply: bool = True) -> WireRead:
    """Every driver read for one server (scopes, failover, leases), no DB access.

    Split out of the pull so the scheduled task can read all due servers
    concurrently (#5008) and write the results one server at a time. Driver
    failures are recorded on the result, never raised, exactly as the pull
    always did.
    """
    out = WireRead(snapshot_at=snapshot_at, read_driver=server.driver)
    try:
        driver = get_driver(server.driver)
    except ValueError as exc:
        out.errors.append(str(exc))
        out.fatal = True
        return out
    if hasattr(driver, "get_scopes"):
        try:
            out.scopes = await driver.get_scopes(server)
        except Exception as exc:  # noqa: BLE001
            out.scopes_ok = False
            out.errors.append(f"get_scopes failed: {exc}")
            logger.warning(
                "dhcp_pull_scopes_driver_failed",
                server=str(server.id),
                driver=server.driver,
                error=str(exc),
            )
        # Skipped when ``get_scopes`` itself failed: the server is almost
        # certainly unreachable, and a third WinRM call to it would only add
        # another full timeout to the poll (#1110).
        if apply and out.scopes_ok and hasattr(driver, "get_failover_relationships"):
            try:
                out.failover = await driver.get_failover_relationships(server)
            except Exception as exc:  # noqa: BLE001 — recorded, never fatal to the poll
                out.failover = {"ok": False, "error": str(exc), "relationships": []}
    try:
        out.leases = await driver.get_leases(server)
    except Exception as exc:  # noqa: BLE001 — surface any transport/PS error
        out.lease_error = exc
    return out


async def read_wire_bounded(
    server: DHCPServer,
    snapshot_at: datetime,
    sem: asyncio.Semaphore,
    claim_token_out: dict[Any, str | None],
    timeout_s: float,
    write_mark: WriteMark,
) -> WireRead | None:
    """One server's reads under the pass claim, a concurrency cap and a deadline (#5008).

    Returns ``None`` when a manual Sync or an earlier pass holds the server
    (busy). The claim is kept on success (its token goes in
    ``claim_token_out``) and released by ``pull_leases_from_server`` after the
    write; it is released here on every other exit.
    """
    server_id = server.id
    claimed, token = await _claim_pass(server_id)
    if not claimed:
        logger.info("dhcp_pull_leases_server_busy", server=str(server_id))
        return None
    try:
        async with sem:
            try:
                wire = await asyncio.wait_for(read_wire(server, snapshot_at), timeout_s)
            except TimeoutError:
                # The worker thread under a WinRM call cannot be cancelled; it
                # finishes on its own and its answer is dropped.
                msg = f"read timed out after {timeout_s:g}s"
                wire = WireRead(snapshot_at=snapshot_at, read_driver=server.driver)
                wire.scopes_ok = False
                wire.errors.append(msg)
                wire.lease_error = TimeoutError(msg)
    except BaseException:
        await _release_pass(server_id, token)
        raise
    wire.write_mark = write_mark
    claim_token_out[server_id] = token
    return wire


# #4776 — the claim on the scheduled SCAN as a whole (the task that walks every
# agentless server). The per-server claim bounds one server; two scans reading
# different unreachable servers at once still held every worker process.
# Renewed like the per-server claim, so it lasts as long as the scan does.
_SCAN_CLAIM_KEY = "dhcp:pull_leases:scan"


async def claim_scan() -> tuple[bool, str | None]:
    return await _claim_key(_SCAN_CLAIM_KEY)


async def release_scan(token: str | None) -> None:
    await _release_key(_SCAN_CLAIM_KEY, token)


_SYNC_ERROR_MAX = 2000
_SYNC_ERROR_SHOWN = 3


def _defer_server_writes(server: DHCPServer, result: PullLeasesResult) -> None:
    """Move the server row's pending column changes onto ``result`` (#6480).

    The server row is the last lock a transaction takes (``lock_order``): the
    next flush would take it here, and hold it while the pull goes on to wait
    for address rows and the audit-chain lock. The object keeps the values, so
    the rest of the pull reads them. Call it before the next query.
    """
    state = sa_inspect(server)
    for attr in state.mapper.column_attrs:
        if state.attrs[attr.key].history.has_changes():
            _set_server(server, result, attr.key, getattr(server, attr.key))


def _set_server(server: DHCPServer, result: PullLeasesResult, key: str, value: Any) -> None:
    result.server_values[key] = value
    set_committed_value(server, key, value)


async def _write_server_values(db: AsyncSession, server_id: Any, result: PullLeasesResult) -> None:
    """The pull's writes of its own server row, after everything else."""
    if not result.server_values:
        return
    await db.execute(
        update(DHCPServer)
        .where(DHCPServer.id == server_id)
        .values(**result.server_values)
        .execution_options(synchronize_session=False)
    )


def _summarise_errors(errors: list[str]) -> str:
    """Concise, bounded one-liner naming the failing parts (first few errors)."""
    shown = "; ".join(errors[:_SYNC_ERROR_SHOWN])
    if len(errors) > _SYNC_ERROR_SHOWN:
        shown += f" (+{len(errors) - _SYNC_ERROR_SHOWN} more)"
    return shown[:_SYNC_ERROR_MAX]


async def pull_leases_from_server(
    db: AsyncSession,
    server: DHCPServer,
    *,
    apply: bool = True,
    recount: bool = True,
    release_txn_for_wire: bool = False,
    prefetched: WireRead | None = None,
    claim_token: str | None = None,
) -> PullLeasesResult:
    """Pull leases, then record the outcome on the server row (#2306).

    Single place for both callers (scheduled task + manual Sync leases). A
    pull that returns any ``result.errors`` is FAILING — including a partial
    one (scopes read but the lease read failed, or one scope's enumeration
    failed); the summary names the failing parts. Only a clean pull clears
    ``last_sync_error``. Agent-based drivers are not applicable and untouched.

    A ``busy`` result (#2262) records nothing: this call did no pull, so it
    has no outcome to report, and the pass that holds the server records its
    own. Writing the row here would also wait on that pass's row lock, so a
    manual Sync that should answer 409 at once would hang until it finished.

    The server row (``last_sync_at``, ``last_sync_error``, what the server
    holds) is written last (#6480), so the caller commits, or recounts and
    commits, and does nothing that waits for another lock in between.

    Ends by recounting the subnets whose mirrors changed (#3345). A caller
    pulling several servers in one transaction passes ``recount=False`` and
    recounts ``result.touched_subnet_ids`` itself after the last pull: the
    recount takes the audit-chain lock and subnet / block row locks until
    commit, and must not hold them through the next server's driver call.

    ``release_txn_for_wire`` (#4776, the scheduled task) commits before the
    driver reads, so no transaction is open while a WinRM call waits on an
    unreachable host, and takes the pull lock again afterwards. It commits
    whatever the caller had pending, so only a caller that wants that sets it.

    ``prefetched`` (#5008) is a ``WireRead`` the caller already took, under the
    pass claim whose token it passes as ``claim_token``; the pull then does no
    driver read and releases that claim when done. It needs
    ``release_txn_for_wire`` (the write phase re-takes the pull lock).

    A write-through to the server that overlaps the reads or the merge makes
    the pull ``busy`` with nothing changed (#7443, ``windows_write_mark``).
    """
    server_id = server.id
    if apply and release_txn_for_wire and prefetched is None:
        # #4776 — the reads run with no transaction, so the advisory lock does
        # not span them; claim the whole pass instead (one pull per server at
        # a time, reads included).
        claimed, claim_token = await _claim_pass(server_id)
        if not claimed:
            logger.info("dhcp_pull_leases_server_busy", server=str(server_id))
            return PullLeasesResult(busy=True)
    guard = _MergeGuard()
    try:
        result = await _pull_leases_core(
            db,
            server,
            apply=apply,
            release_txn_for_wire=release_txn_for_wire,
            prefetched=prefetched,
            guard=guard,
        )
        if not await guard.settle(db):
            # The rollback expired what the merge had touched.
            await db.refresh(server)
            result = _server_written(server_id)
    except BaseException:
        if guard.savepoint is not None and guard.savepoint.is_active:
            await guard.savepoint.rollback()
        raise
    finally:
        await _release_pass(server_id, claim_token)
    if apply and not result.busy and is_agentless(server.driver):
        failed = bool(result.errors)
        _set_server(
            server,
            result,
            "last_sync_error",
            _summarise_errors(result.errors) if failed else None,
        )
        _set_server(server, result, "last_sync_error_at", datetime.now(UTC) if failed else None)
    if apply and recount:
        await recount_subnets_and_blocks(db, result.touched_subnet_ids)
    if apply and not result.busy:
        await _write_server_values(db, server_id, result)
    return result


async def _pull_leases_core(
    db: AsyncSession,
    server: DHCPServer,
    *,
    apply: bool = True,
    release_txn_for_wire: bool = False,
    prefetched: WireRead | None = None,
    guard: _MergeGuard | None = None,
) -> PullLeasesResult:
    """Poll ``server`` for active leases and reconcile into the DB.

    ``apply=False`` returns the counts without writing — useful for
    dry-run previews from the UI.

    Only drivers registered as agentless participate; agent-based
    drivers (kea) already stream lease events over the agent channel
    and would double-count.
    """
    result = PullLeasesResult()
    # Subnets whose mirror rows this pull created or removed; recounted once
    # at the end, never per lease (#3345).
    touched_subnets = result.touched_subnet_ids

    if not is_agentless(server.driver):
        result.errors.append(
            f"driver {server.driver!r} is agent-based; lease pull is not applicable"
        )
        return result

    try:
        driver = get_driver(server.driver)
    except ValueError as exc:
        result.errors.append(str(exc))
        return result

    # #2262 — one pull per server at a time. Two overlapping pulls both saw a
    # new lease as absent and both inserted it; every later pull then failed
    # on that address. A dry run writes nothing and needs no lock. This
    # advisory lock lasts one transaction: with ``release_txn_for_wire`` it
    # covers the write phase only, and the pass-wide claim
    # (``_claim_pass``, taken by the caller) covers the reads.
    if prefetched is None and apply and not await _try_lock_server(db, server):
        result.busy = True
        logger.info("dhcp_pull_leases_server_busy", server=str(server.id))
        return result

    # #4776 — every driver read first, with no transaction open when asked
    # (``release_txn_for_wire``): a WinRM host that answers nothing holds the
    # call for its whole timeout, and an ``idle in transaction`` session keeps
    # locks a migration's ALTER TABLE waits behind. The reads are no longer
    # interleaved with the writes; the pass writes once they are all in hand.
    #
    # Stamped BEFORE the wire reads: everything the wire tells us is a
    # snapshot of the server as of (at latest) this instant, so a DB row an
    # operator created or edited *after* it is newer than our information
    # and the merge must not act on it (#620). The WinRM round-trip is
    # seconds long — long enough for a reservation created in the UI mid-poll
    # to be absent from the wire we're holding, and absence means delete.
    #
    # Read from the DATABASE's clock, not this process's. The guard compares
    # against ``created_at`` / ``modified_at``, which TimestampMixin fills
    # with ``func.now()`` — i.e. Postgres's clock. Comparing those to a local
    # ``datetime.now(UTC)`` is a cross-clock comparison, and on a multi-node
    # appliance (CNPG on another node, chrony drifting) a DB clock running
    # ahead by more than the poll interval would make EVERY row look newer
    # than the snapshot: every reservation skipped, every stale one spared,
    # the reconciler silently converging on nothing. ``clock_timestamp()``,
    # not ``now()`` — the latter is transaction-start time and would drift
    # earlier the longer this transaction runs.
    has_topology = hasattr(driver, "get_scopes")
    read_driver = server.driver
    if prefetched is not None:
        # #5008 — read by the scheduled task, concurrently with the other
        # servers; only the write phase runs here.
        wire_read = prefetched
        read_driver = prefetched.read_driver
        snapshot_at = prefetched.snapshot_at
        mark = prefetched.write_mark
        if wire_read.fatal:
            result.errors.extend(wire_read.errors)
            return result
    else:
        mark = await read_write_mark(db, server.id) if apply else None
        snapshot_at = (await db.execute(select(func.clock_timestamp()))).scalar_one()
        if apply and release_txn_for_wire:
            await db.commit()  # releases the pull lock; re-taken below
        wire_read = await read_wire(server, snapshot_at, apply=apply)
    wire_scopes = wire_read.scopes
    scopes_ok = wire_read.scopes_ok
    failover = wire_read.failover
    result.errors.extend(wire_read.errors)
    wire = wire_read.leases
    lease_error = wire_read.lease_error

    if apply and release_txn_for_wire:
        if not await _try_lock_server(db, server):
            result.busy = True
            logger.info("dhcp_pull_leases_server_busy", server=str(server.id))
            return result
        # The server may have been deleted while the reads ran.
        fresh = await db.get(DHCPServer, server.id, populate_existing=True)
        if fresh is None:
            result.busy = True
            logger.info("dhcp_pull_leases_server_gone", server=str(server.id))
            return result
        # Re-pointed at another driver (or an agent-based one) while the reads
        # ran: what we hold came from the old one and must not be written.
        if fresh.driver != read_driver or not is_agentless(fresh.driver):
            result.busy = True
            logger.info("dhcp_pull_leases_server_changed", server=str(server.id))
            return result

    # #7443 — never merge what was read while SpatiumDDI was writing.
    if apply:
        if mark is None or await written_since(db, mark):
            return _server_written(server.id)
        if guard is not None:
            guard.mark = mark
            guard.savepoint = await db.begin_nested()

    subnets = await _load_subnet_cache(db)
    # #6200 — the same network in several IP spaces: decided once, before
    # anything is written, for the scopes and the leases alike.
    shared = await _shared_networks(db, server.server_group_id, subnets)
    _warn_shared_networks(shared, wire_scopes, wire, result)

    # Phase 1 — topology (scopes + pools + reservations). Optional: only
    # runs for drivers that expose ``get_scopes``. For each scope whose
    # CIDR matches a known IPAM subnet, upsert the scope, then diff-merge
    # its pools and statics against what Windows reports. Scopes whose CIDR
    # has no matching IPAM subnet are skipped — we intentionally do not
    # auto-create subnets (that belongs in a separate workflow).
    if has_topology:
        observations = await _observe_topology(
            db, server, wire_scopes, failover, result, apply=apply, scopes_ok=scopes_ok
        )
        owned = [
            wscope
            for wscope in wire_scopes
            if observations is None or _owns_scope(server, wscope, observations, result)
        ]
    else:
        owned = []

    # #6208 — every row the writes below share with another writer, before the
    # first of them (``lock_order``).
    if apply:
        await _lock_pull_rows(db, server, owned, wire if lease_error is None else [], subnets)

    if has_topology:
        for wscope in owned:
            await _upsert_scope(
                db, server, wscope, subnets, shared, result, apply=apply, snapshot_at=snapshot_at
            )
        # The reservation mirrors' subnets are in ``touched_subnet_ids`` and
        # recounted with the lease mirrors' after the pull, never here: the
        # recount holds the audit-chain lock and subnet / block row locks to
        # commit (#3354).

    # Phase 2 — leases.
    if lease_error is not None:
        result.errors.append(f"get_leases failed: {lease_error}")
        logger.warning(
            "dhcp_pull_leases_driver_failed",
            server=str(server.id),
            driver=server.driver,
            error=str(lease_error),
        )
        return result

    result.server_leases = len(wire)

    # Fold each client-supplied hostname to a safe LDH form at ingress
    # (issue #597) so the raw wire value — which flows into IPAM.hostname and
    # the lease row below — can't carry spaces / control chars / a zone-file
    # newline. The DDNS path re-sanitizes idempotently. Non-raising by
    # design: a bad hostname must never abort a lease pull.
    for _lease in wire:
        _h = _lease.get("hostname")
        if _h:
            _lease["hostname"] = sanitize_hostname(_h) or None

    scope_cache = await _load_scope_cache(db, server.server_group_id)
    # Inverse map (scope_id -> subnet_id) so the absence-delete branch can
    # resolve a stale lease's owning subnet straight from its scope FK,
    # without an extra query per stale row.
    scope_subnet_ids = {scope_id: subnet_id for subnet_id, scope_id in scope_cache.items()}
    # #844 — subnet ids this server's group actually serves; hoisted out of
    # the per-lease loops (rebuilding the set per lease is O(scopes) each).
    preferred_subnet_ids = set(scope_cache)
    # #2269 — scopes not set to ``on_lease`` keep the lease hostname out of IPAM.
    no_hostname_subnets = await lease_hostname_suppressed_subnets(
        db, group_id=server.server_group_id
    )

    now = datetime.now(UTC)

    # #3617: one lock order with every other lease-path writer
    # (``app.services.lock_order``): this server's lease rows by id, then the
    # lease mirrors this pull may write by id, then (after the per-lease pass,
    # below) the zones its DDNS may write, by id. The pull used to take all
    # three per lease, in wire order, so the expiry sweep (leases → mirrors →
    # zones, #3605) or a lease batch could hold a row this pull wanted next
    # while waiting for one it held. Locking every lease row up front also
    # makes a renewal wait for an expiry sweep that holds the row, so the
    # per-address read below (``populate_existing``) sees what the sweep
    # committed rather than a stale ``state='active'`` (#3624).
    def lease_subnet(ip: str) -> Subnet | None:
        found = _find_containing_subnet(ip, subnets, preferred_subnet_ids=preferred_subnet_ids)
        if found is None:
            return None
        choice = shared.get(ipaddress.ip_network(str(found.network), strict=False))
        return found if choice is None else choice.subnet

    wire_subnet = {
        lease.get("ip_address"): lease_subnet(lease["ip_address"])
        for lease in wire
        if lease.get("ip_address")
    }
    wire = sorted(
        wire,
        key=lambda lease: _write_order(
            wire_subnet.get(lease.get("ip_address")), lease.get("ip_address")
        ),
    )
    if apply:
        # Held since ``_lock_pull_rows``; a mirror the topology added is new.
        mirror_keys = {
            (sn.id, norm_ip(ip)) for ip, sn in wire_subnet.items() if sn is not None and ip
        }
        for held in (
            await db.execute(
                select(DHCPLease)
                .where(DHCPLease.server_id == server.id, DHCPLease.state == "active")
                .execution_options(populate_existing=True)
            )
        ).scalars():
            sid = scope_subnet_ids.get(held.scope_id) if held.scope_id else None
            if sid is None:
                held_subnet = lease_subnet(str(held.ip_address))
                sid = held_subnet.id if held_subnet is not None else None
            if sid is not None:
                mirror_keys.add((sid, norm_ip(str(held.ip_address))))
        locked_mirrors = await lock_mirror_rows(db, mirror_keys, discovered=True)
    else:
        locked_mirrors = []
    # #6392: the ``discovered`` rows a lease takes over, asked once for the
    # whole pull. A dry run locks nothing, so it reads them for its counts.
    found: list[IPAddress] = [row for row in locked_mirrors if row.status == "discovered"]
    if not apply:
        wire_ips_all = [ip for ip, sn in wire_subnet.items() if sn is not None and ip]
        for i in range(0, len(wire_ips_all), 5000):
            res = await db.execute(
                select(IPAddress).where(
                    IPAddress.status == "discovered",
                    IPAddress.address.in_(wire_ips_all[i : i + 5000]),
                )
            )
            found.extend(res.scalars().all())
    takeable = await discovered_rows_a_lease_may_take(db, found)
    # (subnet, mirror row, client hostname) to publish DDNS for, after the pass.
    ddns_todo: list[tuple[Subnet, IPAddress, str | None]] = []

    for lease in wire:
        ip = lease.get("ip_address")
        mac = lease.get("mac_address")
        # #6194 — a client that identifies itself with something other than
        # its MAC is keyed on that identity (``dhcp_lease.duid``).
        duid = None if mac else lease.get("duid")
        iaid = lease.get("iaid") if duid else None
        if not ip:
            continue
        if not mac and not duid:
            result.warnings.append(
                f"lease {ip}: its client id {lease.get('client_id')!r} cannot be stored, "
                f"so the address is not mirrored"
            )
            continue

        containing = wire_subnet.get(ip)
        scope_id = scope_cache.get(containing.id) if containing else None

        # #2262 — every row for the address, newest first. This path keeps one
        # row per address, but overlapping pulls from before it was serialised
        # left installs with two; ``scalar_one_or_none`` raised on those and
        # aborted the server's pull on every tick. Keep the newest, drop the
        # rest (the kept row still holds the address, so no mirror or DDNS
        # teardown).
        lease_q = (
            select(DHCPLease)
            .where(
                DHCPLease.server_id == server.id,
                DHCPLease.ip_address == ip,
            )
            .order_by(DHCPLease.last_seen_at.desc(), DHCPLease.id.desc())
        )
        if apply:
            # #3624 — re-read: the rows were locked above, possibly after a
            # wait on the sweep, and must not keep a value read before it.
            lease_q = lease_q.execution_options(populate_existing=True)
        rows = list((await db.execute(lease_q)).scalars().all())
        existing = rows[0] if rows else None
        if apply and len(rows) > 1:
            for extra in rows[1:]:
                await db.delete(extra)
            # Flushed now: the unit of work orders UPDATEs before DELETEs, so
            # the MAC refresh below could otherwise collide with a surplus row
            # carrying the new MAC on the identity index.
            await db.flush()
            result.duplicates_removed += len(rows) - 1
            logger.info(
                "dhcp_pull_leases_duplicates_removed",
                server=str(server.id),
                ip=ip,
                removed=len(rows) - 1,
            )

        # #6155 — ``seen`` is the lease's sighting stamp after this poll, and
        # ``sighted`` whether this poll is what moved it.
        sighted = True
        seen = _sighting_time(lease.get("expires_at"), now)
        if existing is None:
            if apply:
                # #2262 — an upsert on the lease identity, so a pull racing a
                # writer the lock does not cover still lands one row.
                fields = {
                    "scope_id": scope_id,
                    "hostname": lease.get("hostname"),
                    "client_id": lease.get("client_id"),
                    "state": "active",
                    "expires_at": lease.get("expires_at"),
                    "last_seen_at": seen,
                }
                if duid:
                    identity = ["server_id", "ip_address", "duid", "iaid"]
                    identity_where = DHCPLease.duid.is_not(None)
                else:
                    identity = ["server_id", "ip_address", "mac_address"]
                    identity_where = DHCPLease.duid.is_(None)
                await db.execute(
                    pg_insert(DHCPLease)
                    .values(
                        server_id=server.id,
                        ip_address=ip,
                        mac_address=mac,
                        duid=duid,
                        iaid=iaid,
                        **fields,
                    )
                    .on_conflict_do_update(
                        index_elements=identity, index_where=identity_where, set_=fields
                    )
                )
            result.imported += 1
        else:
            if apply:
                # Detect supersede — same IP, new client (MAC, or DUID and
                # IAID for one without). Stamp a history row recording the
                # OLD client's tenancy on this IP before we overwrite it.
                # MAC comparison is case-insensitive because postgres
                # MACADDR canonicalises to lower-case but the wire format
                # from the driver may not.
                old_mac = str(existing.mac_address) if existing.mac_address else None
                old_client = (old_mac.lower() if old_mac else None, existing.duid, existing.iaid)
                new_client = old_client != (str(mac).lower() if mac else None, duid, iaid)
                if new_client:
                    recorded = await RecordedLeaseEnds.load(
                        db, server_ids=[server.id], leases=[(ip, existing.starts_at)]
                    )
                    recorded.record(db, existing, lease_state="superseded", expired_at=now)
                # Read before the new expiry is written over it.
                sighted = new_client or _expiry_shows_renewal(
                    existing.expires_at, lease.get("expires_at"), now
                )
                if not new_client:
                    # A renewal never moves the stamp back, and nothing else
                    # moves it at all.
                    seen = max(existing.last_seen_at, seen) if sighted else existing.last_seen_at
                existing.mac_address = mac
                existing.duid = duid
                existing.iaid = iaid
                existing.hostname = lease.get("hostname") or existing.hostname
                existing.client_id = lease.get("client_id") or existing.client_id
                existing.state = "active"
                # As the server reports it, "no expiry" included (#6155): a
                # lease that became a reservation must not keep the old one,
                # which would expire it here and hide that it shows no renewals.
                existing.expires_at = lease.get("expires_at")
                existing.last_seen_at = seen
                if scope_id is not None and existing.scope_id != scope_id:
                    existing.scope_id = scope_id
            result.refreshed += 1

        if containing is None:
            result.out_of_scope += 1
            continue

        hostname_suppressed = containing.id in no_hostname_subnets
        ipam_row = (
            await db.execute(
                select(IPAddress).where(
                    IPAddress.subnet_id == containing.id,
                    IPAddress.address == ip,
                )
            )
        ).scalar_one_or_none()

        if ipam_row is None:
            if apply:
                candidate = IPAddress(
                    subnet_id=containing.id,
                    address=ip,
                    status="dhcp",
                    hostname=None if hostname_suppressed else lease.get("hostname"),
                    mac_address=mac,
                    last_seen_at=seen,
                    last_seen_method="dhcp",
                    auto_from_lease=True,
                )
                # #564 — insert inside a savepoint so a concurrent Kea
                # agent lease-event / static-reservation writer racing
                # on the same (subnet_id, address) doesn't 500 the whole
                # sync on uq_ip_address_subnet_address. The helper flush
                # also assigns the PK so _sync_dns_record can reference
                # it below.
                # #6290: this pull holds mirror rows, so it waits for none.
                ipam_row, created = await insert_ipam_mirror_row(db, candidate, incumbent="skip")
                if ipam_row is None:
                    continue  # its holder is writing it; the next pull reads it
                if created:
                    await record_mac_observation(
                        db, ipam_row.id, mac, source="dhcp_lease", seen_at=seen
                    )
                    result.ipam_created += 1
                    touched_subnets.add(containing.id)
                elif ipam_row.auto_from_lease:
                    # Lost the race to a lease-owned row — refresh it
                    # like the elif path below.
                    await _refresh_lease_owned_row(
                        db,
                        ipam_row,
                        lease,
                        mac,
                        seen,
                        sighted=sighted,
                        write_hostname=not hostname_suppressed,
                    )
                    result.ipam_refreshed += 1
                else:
                    # Lost the race to a manual/static row — leave it
                    # alone and skip DDNS, mirroring the manual branch.
                    continue
            else:
                result.ipam_created += 1
        elif ipam_row.auto_from_lease or ipam_row.id in takeable:
            # Only refresh rows we own, and take over a ``discovered`` row
            # nothing of an operator's is on (#6392). Manually-allocated rows
            # are left alone — the lease + IPAM coexist.
            if apply:
                ipam_row.status = "dhcp"
                ipam_row.auto_from_lease = True
                await _refresh_lease_owned_row(
                    db,
                    ipam_row,
                    lease,
                    mac,
                    seen,
                    sighted=sighted,
                    write_hostname=not hostname_suppressed,
                )
            result.ipam_refreshed += 1
        else:
            # Manual allocation — skip DDNS entirely. Whatever hostname
            # the operator set stays put.
            continue

        # DDNS fires off the freshly-mirrored row once every row is written
        # (#3617, the order above).
        if apply and ipam_row is not None:
            ddns_todo.append((containing, ipam_row, lease.get("hostname")))

    # Absence-delete: any active lease we have for this server that did
    # NOT appear in the wire response was removed on the DHCP server
    # (admin purge, manual release, etc). Drop the DB row and any IPAM
    # mirror we created. Manually-allocated IPAM rows (auto_from_lease
    # False) are intentionally left alone — the operator owns those.
    wire_ips = {lease.get("ip_address") for lease in wire if lease.get("ip_address")}

    # Zero-wire floor guard (#482). An empty lease response is
    # indistinguishable from a transient driver hiccup that returned [] WITHOUT
    # raising (e.g. Get-DhcpServerv4Scope momentarily reporting no scopes —
    # "empty" isn't an error, so the driver's ErrorActionPreference='Stop'
    # doesn't catch it and #426's parse-reraise doesn't fire). Rather than let
    # a single empty poll absence-delete EVERY tracked lease + IPAM mirror,
    # skip the sweep this cycle and let the time-based dhcp_lease_cleanup expiry
    # sweep reclaim genuinely-removed leases once they pass expires_at.
    # (Realistic hard failures already raise and returned above.)
    if not wire_ips:
        # The floor guard skips absence-delete on an empty wire UNLESS the empty
        # response is authoritative: it is only authoritative when the server's
        # group has no live (non-soft-deleted) scopes left to serve. In that case
        # — e.g. the group's last scope was just deleted (#623) — an empty wire is
        # expected, so we fall through and let the absence-delete below reclaim
        # any leases the scope-delete race left stranded (rather than waiting for
        # the time-based expiry sweep). If live scopes remain (or the server has
        # no group), keep the conservative skip.
        authoritative_empty = False
        if server.server_group_id is not None:
            live_scopes = (
                await db.execute(
                    select(func.count())
                    .select_from(DHCPScope)
                    .where(DHCPScope.group_id == server.server_group_id)
                )
            ).scalar_one()
            authoritative_empty = live_scopes == 0

        if not authoritative_empty:
            active_count = (
                await db.execute(
                    select(func.count())
                    .select_from(DHCPLease)
                    .where(DHCPLease.server_id == server.id, DHCPLease.state == "active")
                )
            ).scalar_one()
            if active_count:
                result.errors.append(
                    f"empty lease response with {active_count} tracked active "
                    "lease(s) — skipping absence-delete (#482); the expiry sweep "
                    "reclaims any genuinely-removed leases"
                )
                logger.warning(
                    "dhcp_pull_empty_wire_skip_absence_delete",
                    server=str(server.id),
                    driver=server.driver,
                    active=active_count,
                )
            if apply:
                _set_server(server, result, "last_sync_at", now)
                await db.flush()
            return result

        # Authoritative empty — fall through. ``~DHCPLease.ip_address.in_(set())``
        # matches every active lease for this server, so the absence-delete loop
        # purges each (row + auto_from_lease mirror + DDNS) via purge_lease.
        logger.info(
            "dhcp_pull_empty_wire_authoritative",
            server=str(server.id),
            driver=server.driver,
        )

    stale_leases = list(
        (
            await db.execute(
                select(DHCPLease).where(
                    DHCPLease.server_id == server.id,
                    DHCPLease.state == "active",
                    ~DHCPLease.ip_address.in_(wire_ips),
                )
            )
        )
        .scalars()
        .all()
    )
    if apply:
        await _publish_pull_ddns(db, server, ddns_todo, stale_leases, locked_mirrors, result)
    for stale in stale_leases:
        # Scope the mirror lookup to the lease's owning subnet — the same
        # discipline as the upsert/create branch above. The unscoped
        # address-only lookup both crashed (MultipleResultsFound) and
        # revoked unrelated mirrors when two IPSpaces/VRFs carry the same
        # private address (e.g. 10.0.0.50). Resolve the subnet via the
        # lease's scope FK when present, else longest-prefix match.
        stale_subnet_id = scope_subnet_ids.get(stale.scope_id) if stale.scope_id else None
        if stale_subnet_id is None:
            stale_containing = lease_subnet(str(stale.ip_address))
            stale_subnet_id = stale_containing.id if stale_containing else None
        if apply:
            # Shared teardown: revoke DDNS (best-effort) → delete the
            # auto_from_lease mirror → stamp ``removed`` history → delete the
            # lease. Pass the subnet we already resolved so the helper keeps the
            # per-poll O(1) resolution. Same helper the delete_lease endpoint
            # and scope deletion use (DRY).
            if await purge_lease(
                db, stale, subnet_id=stale_subnet_id, now=now, touched_subnets=touched_subnets
            ):
                result.ipam_revoked += 1
        elif stale_subnet_id is not None:
            # Dry-run (apply=False): count the mirror the purge WOULD remove,
            # without writing, so the UI preview stays accurate.
            mirror = (
                await db.execute(
                    select(IPAddress).where(
                        IPAddress.subnet_id == stale_subnet_id,
                        IPAddress.address == stale.ip_address,
                        IPAddress.auto_from_lease.is_(True),
                    )
                )
            ).scalar_one_or_none()
            if mirror is not None:
                result.ipam_revoked += 1
        result.removed += 1

    if apply:
        _set_server(server, result, "last_sync_at", now)
        await db.flush()

    return result


# ── helpers ───────────────────────────────────────────────────────────


def _write_order(subnet: Any, address: Any) -> tuple[str, int, int, str]:
    """(subnet id, address version, int address): the lease batches' write
    order (#3480, #3601), which the pull follows too (#3617)."""
    key = str(subnet.id) if subnet is not None else ""
    ip = norm_ip(str(address or ""))
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return (key, 0, 0, ip)
    return (key, addr.version, int(addr), ip)


async def _publish_pull_ddns(
    db: AsyncSession,
    server: DHCPServer,
    todo: list[tuple[Subnet, IPAddress, str | None]],
    stale_leases: list[DHCPLease],
    locked_mirrors: list[IPAddress],
    result: PullLeasesResult,
) -> None:
    """The pull's DDNS, after every lease and mirror row is written (#3617).

    Every zone the publishes below and the absence-delete revokes after them
    may write is locked first, in id order: one address's zones after
    another's are not in id order, and a revoke took the reverse zone before
    the forward one. Gate-keeping lives inside the service (subnet DDNS,
    policy, static override, idempotency). Any exception is logged but doesn't
    break the pull — DNS will reconcile next tick either way.
    """
    from app.api.v1.ipam.router import _resolve_effective_dns  # noqa: PLC0415
    from app.services.dns.ddns import apply_ddns_for_lease  # noqa: PLC0415

    stale_ips = {norm_ip(str(lease.ip_address)) for lease in stale_leases}
    await lock_zones_for_addresses(
        db,
        publishing=[(subnet, row) for subnet, row, _host in todo],
        retracting=[m for m in locked_mirrors if norm_ip(str(m.address)) in stale_ips],
        ddns=True,
    )
    for subnet, row, hostname in todo:
        try:
            fired = await apply_ddns_for_lease(
                db, subnet=subnet, ipam_row=row, client_hostname=hostname
            )
            # #428 — record the affected DNS group(s) so the task wakes the
            # agent after commit (instead of waiting the safety tick).
            if fired:
                group_ids, _, _ = await _resolve_effective_dns(db, subnet)
                result.dns_wake_group_ids.update(str(g) for g in group_ids)
        except Exception as exc:  # noqa: BLE001
            logger.warning(
                "dhcp_pull_leases_ddns_failed",
                server=str(server.id),
                ip=str(row.address),
                error=str(exc),
            )


@dataclass
class _Topology:
    """What the ownership check needs: the group's observations + the clock."""

    obs: GroupObservations
    now: datetime


async def _observe_topology(
    db: AsyncSession,
    server: DHCPServer,
    wire_scopes: list[dict[str, Any]],
    failover: dict[str, Any] | None,
    result: PullLeasesResult,
    *,
    apply: bool,
    scopes_ok: bool,
) -> _Topology | None:
    """Record what this server holds and its failover relationships (#1110),
    then load the group's observations for the ownership check.

    Returns None when there is no one to share a scope with — a groupless
    server, or a group with a single Windows member — so the reconcile runs
    exactly as it always has.

    ``failover`` is the driver's relationship read, taken with the other wire
    reads (#4776); None when it was skipped, which it is when ``get_scopes``
    itself failed: the server is almost certainly unreachable, and a third
    WinRM call to it would only add another full timeout to the poll. Its
    last-known relationships stay in force.
    """
    now = datetime.now(UTC)
    if apply and scopes_ok:
        await record_scope_observation(db, server, wire_scopes, now=now)
        _defer_server_writes(server, result)
    if failover is not None:
        if not failover.get("ok"):
            result.warnings.append(
                f"could not read failover relationships: {failover.get('error')} — keeping "
                f"the last ones read"
            )
            logger.warning(
                "dhcp_pull_failover_read_failed",
                server=str(server.id),
                error=str(failover.get("error")),
            )
        await record_failover_observation(db, server, failover, now=now)
        _defer_server_writes(server, result)
    if server.server_group_id is None or not wire_scopes:
        return None
    if apply:
        await db.flush()
    obs = await load_group_observations(db, server.server_group_id)
    if len(obs.members) < 2:
        return None
    return _Topology(obs=obs, now=now)


def _owns_scope(
    server: DHCPServer, wscope: dict[str, Any], topo: _Topology, result: PullLeasesResult
) -> bool:
    """Is ``server`` the member whose view of this scope gets imported?

    With more than one Windows member holding a scope, every member's pass
    used to merge its own view — so two failover partners that disagreed
    (they do not sync configuration) undid each other on every poll, and the
    reservations and DNS records that differed were created and torn down
    each time. One member imports; the others only report (#1110).

    The owner's pass is also the one that reports how the scope is served,
    so a condition is said once per poll rather than once per holder.
    """
    cidr = canonical_cidr(wscope.get("subnet_cidr"))
    if cidr is None:
        return True
    owner = reconcile_owner(server, cidr, topo.obs, now=topo.now)
    if owner.id != server.id:
        result.scopes_deferred += 1
        return False
    holders = topo.obs.holders(cidr, now=topo.now)
    if len(holders) >= 2:
        serving = classify_serving(holders, topo.obs.members)
        if serving.verdict in (
            Verdict.UNCOORDINATED,
            Verdict.UNKNOWN,
            Verdict.SPLIT_SCOPE,
        ) or bool(serving.drift):
            result.warnings.append(f"scope {cidr}: {serving.detail}")
    return True


async def _lock_pull_rows(
    db: AsyncSession,
    server: DHCPServer,
    wscopes: list[dict[str, Any]],
    wire: list[dict[str, Any]],
    subnets: list[tuple[Subnet, ipaddress._BaseNetwork]],
) -> None:
    """Take, in ``lock_order``, what this pull's writes share with other
    writers: the reservation gate, the gates of the scopes it may write (a
    delete of one takes its scope row before the address rows, this pull the
    other way round), the server's lease rows, every address row
    of the reservations and lease mirrors it may write, and their zones (#6208).

    One pass per table, before the first write. The merge used to lock one
    reservation's address, then write it, then lock the next: beside a bulk
    delete, which holds its address rows and then reaches the reservations
    through the foreign key, that was a deadlock and a 500 for one of them,
    with the reservations already removed from the Windows server.
    """
    await lock_reservation_gate(db, server.server_group_id, exclusive=True)
    wired = set()
    for wscope in wscopes:
        try:
            wired.add(ipaddress.ip_network(str(wscope.get("subnet_cidr")), strict=False))
        except ValueError:
            continue
    held_scopes = await _load_scope_cache(db, server.server_group_id)
    await lock_scope_gates(
        db,
        [held_scopes[s.id] for s, n in subnets if n in wired and s.id in held_scopes],
        exclusive=False,
    )
    await lock_lease_rows(db, DHCPLease.server_id == server.id)

    # Read again under the gates: a scope deleted while they were waited for.
    scope_cache = await _load_scope_cache(db, server.server_group_id)
    # Every subnet of a network: several IP spaces can hold the same one, and
    # the rows of them all are locked, whichever the merge then writes.
    by_net: dict[ipaddress._BaseNetwork, list[Subnet]] = {}
    net_of: dict[Any, ipaddress._BaseNetwork] = {}
    for found, network in subnets:
        by_net.setdefault(network, []).append(found)
        net_of[found.id] = network
    # (subnet id, address) -> the hostname the wire gives a reservation there.
    reserved: dict[tuple[Any, str], str] = {}
    scope_ids: list[Any] = []
    wire_subnets: dict[Any, Subnet] = {}
    for wscope in wscopes:
        try:
            net = ipaddress.ip_network(str(wscope.get("subnet_cidr")), strict=False)
        except ValueError:
            continue
        for subnet in by_net.get(net, []):
            wire_subnets[subnet.id] = subnet
            if subnet.id in scope_cache:
                scope_ids.append(scope_cache[subnet.id])
            for wstatic in _dedupe_wire_statics(wscope.get("statics") or []).values():
                reserved[(subnet.id, norm_ip(str(wstatic["ip_address"])))] = str(
                    wstatic.get("hostname") or ""
                )

    ids: set[Any] = set()
    static_ids: list[str] = []
    subnet_of = {scope_id: subnet_id for subnet_id, scope_id in scope_cache.items()}
    if scope_ids:
        for static_id, ip_id, address, scope_id in (
            await db.execute(
                select(
                    DHCPStaticAssignment.id,
                    DHCPStaticAssignment.ip_address_id,
                    DHCPStaticAssignment.ip_address,
                    DHCPStaticAssignment.scope_id,
                ).where(DHCPStaticAssignment.scope_id.in_(scope_ids))
            )
        ).all():
            static_ids.append(str(static_id))
            if ip_id is not None:
                ids.add(ip_id)
            reserved.setdefault((subnet_of[scope_id], norm_ip(str(address))), "")

    # The lease mirrors: every address the wire leases or this server held.
    mirrors: set[tuple[Any, str]] = set()
    held = (
        await db.execute(
            select(DHCPLease.ip_address).where(
                DHCPLease.server_id == server.id, DHCPLease.state == "active"
            )
        )
    ).scalars()
    preferred = set(scope_cache) | set(wire_subnets)
    for ip in {str(a) for a in held} | {str(x["ip_address"]) for x in wire if x.get("ip_address")}:
        containing = _find_containing_subnet(ip, subnets, preferred_subnet_ids=preferred)
        if containing is not None:
            for subnet in by_net[net_of[containing.id]]:
                mirrors.add((subnet.id, norm_ip(ip)))
                wire_subnets[subnet.id] = subnet

    by_subnet: dict[Any, list[str]] = {}
    for subnet_id, address in set(reserved) | mirrors:
        by_subnet.setdefault(subnet_id, []).append(address)
    for i in range(0, len(static_ids), _LOCK_CHUNK):
        ids.update(
            (
                await db.execute(
                    select(IPAddress.id).where(
                        IPAddress.static_assignment_id.in_(static_ids[i : i + _LOCK_CHUNK])
                    )
                )
            ).scalars()
        )
    for subnet_id, addresses in by_subnet.items():
        for i in range(0, len(addresses), _LOCK_CHUNK):
            ids.update(
                (
                    await db.execute(
                        select(IPAddress.id).where(
                            IPAddress.subnet_id == subnet_id,
                            IPAddress.address.in_(addresses[i : i + _LOCK_CHUNK]),
                        )
                    )
                ).scalars()
            )

    ordered = sorted(ids)
    rows: list[IPAddress] = []
    for i in range(0, len(ordered), _LOCK_CHUNK):
        rows.extend(
            (
                await db.execute(
                    select(IPAddress)
                    .where(IPAddress.id.in_(ordered[i : i + _LOCK_CHUNK]))
                    .order_by(IPAddress.id)
                    .with_for_update()
                    .execution_options(populate_existing=True)
                )
            ).scalars()
        )

    # Zones: of what those addresses publish now, and of what the merge and
    # DDNS may publish for them, the ones with no row yet included.
    at = {(r.subnet_id, norm_ip(str(r.address))): r for r in rows}

    def _publish(key: tuple[Any, str], hostname: str) -> tuple[Subnet | None, Any]:
        row = at.get(key)
        return wire_subnets.get(key[0]), SimpleNamespace(
            id=row.id if row is not None else uuid.uuid4(),
            address=key[1],
            hostname=hostname or (row.hostname if row is not None else None),
            forward_zone_id=row.forward_zone_id if row is not None else None,
            reverse_zone_id=row.reverse_zone_id if row is not None else None,
            extra_zone_ids=row.extra_zone_ids if row is not None else None,
        )

    zones = await zone_ids_for_addresses(
        db,
        publishing=[
            _publish(key, name) for key, name in reserved.items() if key[0] in wire_subnets
        ],
        retracting=rows,
    )
    zones |= await zone_ids_for_addresses(
        db, publishing=[_publish(key, "lease") for key in mirrors], ddns=True
    )
    if zones:
        await lock_zone_rows(db, zones)


async def _load_subnet_cache(db: AsyncSession) -> list[tuple[Subnet, ipaddress._BaseNetwork]]:
    """Return ``[(subnet, network)]`` once per call — containment checks
    run in Python to keep the path driver-agnostic and avoid N+1 SQL.
    Cheap at any realistic subnet count.
    """
    res = await db.execute(select(Subnet))
    out: list[tuple[Subnet, ipaddress._BaseNetwork]] = []
    for s in res.scalars().all():
        try:
            net = ipaddress.ip_network(str(s.network), strict=False)
        except (ValueError, TypeError):
            continue
        out.append((s, net))
    return out


@dataclass
class _SharedNetwork:
    """A network several IP spaces hold, and which subnet this group's is."""

    subnet: Subnet | None  # None: cannot be told, so nothing is written
    spaces: list[str]
    group_name: str
    # Spaces whose subnet also carries a scope of the group (an earlier
    # duplicate) and is not the one chosen.
    stray: list[str]


async def _shared_networks(
    db: AsyncSession,
    group_id: Any,
    subnets: list[tuple[Subnet, ipaddress._BaseNetwork]],
) -> dict[ipaddress._BaseNetwork, _SharedNetwork]:
    by_net: dict[ipaddress._BaseNetwork, list[Subnet]] = {}
    for subnet, net in subnets:
        by_net.setdefault(net, []).append(subnet)
    duplicated = {net: found for net, found in by_net.items() if len(found) > 1}
    if not duplicated:
        return {}
    scoped = set(await _load_scope_cache(db, group_id))
    group = await db.get(DHCPServerGroup, group_id) if group_id else None
    names = {
        space_id: name
        for space_id, name in (await db.execute(select(IPSpace.id, IPSpace.name))).all()
    }
    out: dict[ipaddress._BaseNetwork, _SharedNetwork] = {}
    for net, found in duplicated.items():
        chosen = await choose_group_subnet(db, group_id, found, scoped)
        out[net] = _SharedNetwork(
            subnet=chosen,
            spaces=sorted(names.get(s.space_id, "?") for s in found),
            group_name=group.name if group is not None else "",
            stray=sorted(
                names.get(s.space_id, "?") for s in found if s.id in scoped and s is not chosen
            ),
        )
    return out


def _warn_shared_networks(
    shared: dict[ipaddress._BaseNetwork, _SharedNetwork],
    wire_scopes: list[dict[str, Any]],
    wire: list[dict[str, Any]],
    result: PullLeasesResult,
) -> None:
    """Say once per network the server uses that it could not be placed."""
    if not shared:
        return
    used: set[ipaddress._BaseNetwork] = set()
    for wscope in wire_scopes:
        cidr = wscope.get("subnet_cidr")
        if cidr:
            used.add(ipaddress.ip_network(cidr, strict=False))
    addresses = [ipaddress.ip_address(x["ip_address"]) for x in wire if x.get("ip_address")]
    used.update(net for net in shared if any(address in net for address in addresses))
    for net in sorted(used & set(shared), key=str):
        choice = shared[net]
        where = ", ".join(choice.spaces)
        if choice.subnet is None:
            result.warnings.append(
                f"scope {net}: this network is in IP spaces {where} and none of them can be "
                f"told apart as server group {choice.group_name!r}'s, so its scope, "
                f"reservations and addresses were not imported or updated. Assign the right "
                f"subnet (or its block or space) to that group."
            )
        elif choice.stray:
            result.warnings.append(
                f"scope {net}: server group {choice.group_name!r} also has a scope for it in IP "
                f"space {', '.join(choice.stray)}, which is no longer refreshed. Deleting that "
                f"scope would delete the scope on the Windows server too."
            )


async def _load_scope_cache(db: AsyncSession, group_id: Any) -> dict[Any, Any]:
    """Map ``subnet_id -> scope_id`` for active scopes served by this
    server's group. Windows leases have no scope backlink until we
    resolve through the IPAM subnet — this lookup wires the
    ``DHCPLease.scope_id`` FK when the subnet has a scope in this group,
    and leaves it NULL otherwise.
    """
    if group_id is None:
        return {}
    # #426: do NOT filter is_active here. The Windows lease pull now
    # enumerates ALL scopes (it dropped its ``State -eq 'Active'`` scope
    # pre-filter), so a lease living in a deactivated-but-existing scope
    # would otherwise get scope_id=NULL even though its scope is right
    # here. Match the wire reads so the FK backlink wires correctly.
    res = await db.execute(
        select(DHCPScope.subnet_id, DHCPScope.id).where(
            DHCPScope.group_id == group_id,
        )
    )
    return {subnet_id: scope_id for subnet_id, scope_id in res.all()}


async def _load_trashed_scope_nets(
    db: AsyncSession, group_id: Any
) -> list[tuple[Any, ipaddress._BaseNetwork]]:
    """``[(scope_id, network)]`` for this group's scopes in the Trash (#3733),
    each with its subnet's network, read even when the subnet is in the Trash
    with it (a subnet delete trashes its scopes).

    ``_load_scope_cache`` leaves these out, so an address of a trashed scope
    no longer ranks its subnet first and falls back to the global
    longest-prefix match. The lease-events handler matches such an address
    against these networks and takes no event for it: a scope in the Trash
    gets no lease, mirror or DDNS record back.
    """
    if group_id is None:
        return []
    res = await db.execute(
        select(DHCPScope.id, Subnet.network)
        .join(Subnet, Subnet.id == DHCPScope.subnet_id)
        .where(DHCPScope.group_id == group_id, DHCPScope.deleted_at.is_not(None))
        .execution_options(include_deleted=True)
    )
    out: list[tuple[Any, ipaddress._BaseNetwork]] = []
    for scope_id, network in res.all():
        try:
            out.append((scope_id, ipaddress.ip_network(str(network), strict=False)))
        except (ValueError, TypeError):
            continue
    return out


def _find_containing_subnet(
    ip: str,
    subnets: list[tuple[Subnet, ipaddress._BaseNetwork]],
    preferred_subnet_ids: set[Any] | None = None,
) -> Subnet | None:
    """Longest-prefix match of ``ip`` over ``subnets``.

    ``preferred_subnet_ids`` (#844) carries the subnet ids actually scoped to
    the requesting server's group. IPAM allows the same CIDR in different IP
    spaces (VRF semantics), so a bare longest-prefix over ALL subnets is
    ambiguous on an MSP install — whichever space's row came back first would
    swallow every customer's leases. A subnet the server actually serves
    outranks any equal-or-longer prefix from an unrelated space; the global
    match stays as the fallback for leases in ranges the group has no scope
    for. Remaining ties break on subnet id so resolution is at least
    deterministic across runs.
    """
    try:
        addr = ipaddress.ip_address(ip)
    except (ValueError, TypeError):
        return None
    best: tuple[int, int, str, Subnet] | None = None
    for subnet, net in subnets:
        if addr in net:
            rank = 1 if preferred_subnet_ids and subnet.id in preferred_subnet_ids else 0
            key = (rank, net.prefixlen, str(subnet.id))
            if best is None or key > (best[0], best[1], best[2]):
                best = (rank, net.prefixlen, str(subnet.id), subnet)
    return best[3] if best else None


async def _upsert_scope(
    db: AsyncSession,
    server: DHCPServer,
    wscope: dict[str, Any],
    subnets: list[tuple[Subnet, ipaddress._BaseNetwork]],
    shared: dict[ipaddress._BaseNetwork, _SharedNetwork],
    result: PullLeasesResult,
    *,
    apply: bool,
    snapshot_at: datetime,
) -> None:
    """Upsert one Windows-reported scope + its pools + its reservations.

    Matching: the scope's ``subnet_cidr`` must exactly match an existing
    IPAM ``Subnet.network`` (prefix-length identical). No auto-create. A network
    several IP spaces hold is placed by ``shared``, or left alone (#6200).

    Pools + statics are **diff-merged** against the wire, not replaced (#620).
    They used to be replaced: a Core ``DELETE`` of every pool + reservation
    under the scope, then a re-insert from the wire. That was written when
    ``windows_dhcp`` was a read-only driver and its rows were pure derived
    state. It stopped being true once write-through landed — operators create
    reservations through our UI now, and a reservation owns an ``ip_address``
    mirror that back-links to it by id. Re-inserting minted a fresh id on every
    poll, so the mirror was left pointing at a row Postgres had dropped (and a
    Core ``DELETE`` runs no per-row Python, so nothing released it): the address
    was neither allocated nor free, and deleting the reservation in the UI never
    freed it, because the lookup keyed on the *current* id and matched nothing.

    Merging keeps a reservation's id stable across polls, which is what makes
    the mirror's back-link durable. It also means an unchanged reservation is
    not written at all — so, unlike a detach/re-attach repair, this fires no DNS
    record churn on the steady state. Only real changes touch anything.
    """
    cidr = wscope.get("subnet_cidr")
    if not cidr:
        return
    try:
        target = ipaddress.ip_network(cidr, strict=False)
    except (ValueError, TypeError):
        return

    matching_subnet: Subnet | None = None
    if target in shared:
        matching_subnet = shared[target].subnet
        if matching_subnet is None:
            return  # warned by ``_warn_shared_networks``
    else:
        matching_subnet = next((s for s, net in subnets if net == target), None)
    if matching_subnet is None:
        result.scopes_skipped_no_subnet += 1
        return

    # Scope is keyed by (group_id, subnet_id) now. If the Windows server
    # has no group, skip — a groupless Windows server can't own scopes
    # in the group-centric model (migration assigns every server a
    # singleton group, but a freshly-created unpartitioned server hits
    # this branch until an operator attaches it to a group).
    if server.server_group_id is None:
        result.scopes_skipped_no_subnet += 1
        return

    # DHCPScope eager-loads ``pools`` and ``statics`` collections, so the
    # result iterator must be uniqued before calling scalar_one_or_none().
    existing_scope = (
        (
            await db.execute(
                select(DHCPScope).where(
                    DHCPScope.group_id == server.server_group_id,
                    DHCPScope.subnet_id == matching_subnet.id,
                )
            )
        )
        .unique()
        .scalar_one_or_none()
    )
    if existing_scope is None and await _scope_removed_since(
        db, server.server_group_id, matching_subnet.id, snapshot_at
    ):
        # #6208 — read from the server before the delete took it off there.
        result.warnings.append(
            f"scope {cidr}: it was deleted in SpatiumDDI while this sync was running, "
            "so it was not imported."
        )
        return

    scope_fields = {
        "name": wscope.get("name") or "",
        "description": wscope.get("description") or "",
        "is_active": bool(wscope.get("is_active", True)),
        "lease_time": int(wscope.get("lease_time") or 86400),
        "options": wscope.get("options") or {},
        "address_family": "ipv4",
    }

    if not wscope.get("lease_time", 86400):
        # #6178 — 0 is a scope with no option 51 (damage) or an unlimited
        # lease, which the lease field cannot hold. Keep the stored value (the
        # next save writes it to Windows) and say which it is.
        if existing_scope is not None:
            scope_fields["lease_time"] = existing_scope.lease_time
        found = "an unlimited lease" if wscope.get("lease_unlimited") else "no lease time"
        result.warnings.append(
            f"scope {cidr}: it has {found} on {server.name}. SpatiumDDI keeps "
            f"{scope_fields['lease_time']} seconds; saving the scope writes that to Windows."
        )

    if existing_scope is None:
        if apply:
            existing_scope = DHCPScope(
                group_id=server.server_group_id,
                subnet_id=matching_subnet.id,
                **scope_fields,
            )
            db.add(existing_scope)
            await db.flush()
        result.scopes_imported += 1
    else:
        if apply:
            for field_name, value in scope_fields.items():
                setattr(existing_scope, field_name, value)
        result.scopes_refreshed += 1

    if not apply or existing_scope is None:
        return

    await _merge_pools(db, existing_scope, wscope, result, snapshot_at=snapshot_at)
    await _merge_statics(db, existing_scope, wscope, result, snapshot_at=snapshot_at)
    await db.flush()


def _absence_delete_ok(
    *,
    kind: str,
    cidr: str,
    wire_count: int,
    tracked_count: int,
    enumeration_ok: bool,
    result: PullLeasesResult,
) -> bool:
    """May we treat "absent from the wire" as "deleted on the server"?

    Two ways an empty/short wire list lies, and both end in us deleting rows an
    operator still has (for reservations: their IPAM mirror and DNS records too):

    * the driver told us the enumeration failed (``*_ok`` false) — see #620's
      note on ``_PS_LIST_TOPOLOGY``, whose per-list ``try/catch`` can hand back
      an empty array for a scope that is full of reservations;
    * the enumeration *claims* success but came back wholly empty while we track
      rows — the same ambiguity the lease path's zero-wire floor guard (#482)
      refuses to resolve in favour of deletion.

    Erring toward divergence over data loss: a stale row an operator can delete
    in the UI beats a reservation (and its A record) we tore down on a hiccup.
    """
    if not enumeration_ok:
        result.errors.append(
            f"scope {cidr}: the server's {kind} enumeration failed — keeping the "
            f"{tracked_count} tracked {kind} and skipping the absence-delete this pass"
        )
        return False
    if wire_count == 0 and tracked_count > 0:
        result.errors.append(
            f"scope {cidr}: wire reported 0 {kind} while {tracked_count} are tracked — "
            f"skipping the absence-delete this pass (#482). If they really were removed "
            f"on the server, delete them here to converge."
        )
        return False
    return True


async def _merge_pools(
    db: AsyncSession,
    scope: DHCPScope,
    wscope: dict[str, Any],
    result: PullLeasesResult,
    *,
    snapshot_at: datetime,
) -> None:
    """Diff-merge the scope's pools against the wire, keyed by (start, end).

    Pools carry no IPAM mirror, so churning them strands nothing — but IPAM
    *reads* them (a manual allocation inside a dynamic range is refused), so a
    pool that blinks out of existence between polls briefly opens a hole for an
    operator to allocate an address the DHCP server hands out dynamically.
    """
    if wscope.get("serves_none"):
        # #7385 — the server's whole range is excluded: the rows here are all
        # that is known about it, and none of them is "removed on the server".
        return
    wire = [p for p in (wscope.get("pools") or []) if p.get("start_ip") and p.get("end_ip")]
    existing = list(
        (await db.execute(select(DHCPPool).where(DHCPPool.scope_id == scope.id))).scalars().all()
    )
    by_range = {(norm_ip(str(p.start_ip)), norm_ip(str(p.end_ip))): p for p in existing}

    seen: set[tuple[str, str]] = set()
    for wpool in wire:
        key = (norm_ip(str(wpool["start_ip"])), norm_ip(str(wpool["end_ip"])))
        if key in seen:
            continue
        seen.add(key)
        pool_type = wpool.get("pool_type") or "dynamic"
        row = by_range.get(key)
        if row is None and pool_type == "dynamic" and not wscope.get("pools_ok", True):
            # #7385 — without the exclusions, a range that hands out nothing
            # looks like a pool.
            continue
        if row is None:
            db.add(
                DHCPPool(
                    scope_id=scope.id,
                    start_ip=wpool["start_ip"],
                    end_ip=wpool["end_ip"],
                    pool_type=pool_type,
                    name="",
                )
            )
            result.pools_synced += 1
        elif row.pool_type != pool_type:
            row.pool_type = pool_type
            result.pools_synced += 1

    # #7442 — Windows takes an exclusion only inside the scope's range, so one
    # that lies outside it cannot be on the server, and its absence there is
    # no removal.
    ranges = [
        (ipaddress.ip_address(a), ipaddress.ip_address(b))
        for a, b in (
            (str(p["start_ip"]), str(p["end_ip"]))
            for p in wire
            if (p.get("pool_type") or "dynamic") == "dynamic"
        )
    ]

    def _never_there(row: DHCPPool) -> bool:
        first = ipaddress.ip_address(norm_ip(str(row.start_ip)))
        last = ipaddress.ip_address(norm_ip(str(row.end_ip)))
        return (
            row.pool_type == "excluded"
            and bool(ranges)
            and all(last < start or first > end for start, end in ranges)
        )

    stale = [
        row
        for key, row in by_range.items()
        # Same snapshot guard the reservations get: a pool an operator added
        # mid-poll (write-through pushed it to the server, but our wire read
        # predates it) is absent from a wire that simply never saw it, and
        # deleting it would take IPAM's dynamic-range protection away for a poll
        # — the exact hole this function's docstring warns about.
        if key not in seen
        and not (row.created_at is not None and row.created_at > snapshot_at)
        and not _never_there(row)
    ]
    if not stale:
        return
    if not _absence_delete_ok(
        kind="pools",
        cidr=str(wscope.get("subnet_cidr") or ""),
        wire_count=len(wire),
        tracked_count=len(existing),
        enumeration_ok=bool(wscope.get("pools_ok", True)),
        result=result,
    ):
        return
    for row in stale:
        await db.delete(row)
        result.pools_removed += 1


def _note_kept(result: PullLeasesResult, cidr: str, kept: list[str]) -> None:
    """Record the addresses a pull kept for what hangs off them (#6025)."""
    if not kept:
        return
    result.addresses_kept.extend(kept)
    logger.info("dhcp_pull_reservation_addresses_kept", scope=cidr, addresses=kept)


async def _merge_statics(
    db: AsyncSession,
    scope: DHCPScope,
    wscope: dict[str, Any],
    result: PullLeasesResult,
    *,
    snapshot_at: datetime,
) -> None:
    """Diff-merge the scope's reservations against the wire, keyed by MAC.

    MAC is the key because it is what Windows keys a reservation on and what
    survives an IP change; matching on it lets a relocated reservation keep its
    id — and therefore its IPAM mirror, and therefore its DNS records.

    Every reservation on the wire gets an IPAM mirror, not just the ones created
    through our UI (#620). A reservation is an allocation whoever made it, and
    IPAM that doesn't show it is IPAM that will hand the address out twice.
    ``upsert_ipam_for_static`` is the same helper the UI create path uses, so
    both kinds of reservation produce the same row — but we only call it when
    something actually changed (or the mirror is missing/stale), because it
    re-syncs DNS, and this runs on the beat.
    """
    wire = _dedupe_wire_statics(wscope.get("statics") or [])
    changes_before = result.statics_removed + result.statics_synced
    existing = list(
        (
            await db.execute(
                select(DHCPStaticAssignment).where(DHCPStaticAssignment.scope_id == scope.id)
            )
        )
        .scalars()
        .all()
    )
    # DUID-only DHCPv6 reservations (#3900) are not on a Windows server and
    # must never be judged by its (MAC-keyed) wire.
    existing = [st for st in existing if st.mac_address is not None]
    by_mac = {norm_mac(str(st.mac_address)): st for st in existing}
    # #6196 — the server's names lose this network's own domain before anything
    # compares or stores them, which also repairs names copied in full earlier.
    domains = await _reservation_domains(db, scope, wscope) if wire else []
    wire = {
        mac_key: {
            **wstatic,
            "hostname": reported_reservation_name(
                wstatic.get("hostname"),
                by_mac[mac_key].hostname if mac_key in by_mac else None,
                domains,
            ),
        }
        for mac_key, wstatic in wire.items()
    }
    cidr = str(wscope.get("subnet_cidr") or "")
    for other in wscope.get("non_mac_statics") or []:
        result.warnings.append(
            f"scope {cidr}: the reservation for {other['ip_address']} is keyed on client id "
            f"{other['client_id']}, which is not a MAC address, so it is not imported and "
            f"IPAM does not show the address as reserved"
        )
    # The removals' audit rows, added after the last DNS sync: adding them takes
    # the audit-chain lock, which ``lock_order`` wants after every zone lock.
    audits: list[AuditLog] = []

    # ── 1. absence-delete, first — it frees addresses the wire may be reusing ──
    stale = [
        st
        for mac_key, st in by_mac.items()
        # A reservation created after the snapshot cannot be judged by it: the
        # wire we are holding predates it, so its absence proves nothing.
        if mac_key not in wire and not (st.created_at is not None and st.created_at > snapshot_at)
    ]
    if stale and _absence_delete_ok(
        kind="reservations",
        cidr=cidr,
        wire_count=len(wire),
        tracked_count=len(existing),
        enumeration_ok=bool(wscope.get("statics_ok", True)),
        result=result,
    ):
        # Gone from the server ⇒ the address is not reserved for anyone.
        # Delete the mirror rather than freeing it to ``available``: this is
        # a machine reconcile, and a persisted freed row still renders as a
        # line in the subnet table and still counts toward utilization
        # (#618). Tears the reservation's DNS records down first. A mirror
        # something hangs off is kept instead (#6025): nobody is asked here,
        # and a deleted alias or device record does not reach the Trash.
        for st in stale:
            by_mac.pop(norm_mac(str(st.mac_address)), None)
        result.statics_removed += len(stale)
        kept, _freed = await remove_ipam_for_gone_statics(
            db, scope, stale, touched_subnets=result.touched_subnet_ids, audits=audits
        )
        _note_kept(result, cidr, kept)

    # ── 2. classify what the wire wants against what survived ──
    creates: list[dict[str, Any]] = []
    movers: list[tuple[DHCPStaticAssignment, dict[str, Any]]] = []
    in_place: list[tuple[DHCPStaticAssignment, dict[str, Any]]] = []
    for mac_key, wstatic in wire.items():
        st = by_mac.get(mac_key)
        if st is None:
            creates.append(wstatic)
        # Never overwrite a row an operator touched after we took the wire
        # snapshot — our information is the older of the two. The write-through
        # already pushed their edit to the server, so the next poll reads it back
        # and converges on it.
        elif st.modified_at is not None and st.modified_at > snapshot_at:
            continue
        elif norm_ip(str(st.ip_address)) != norm_ip(str(wstatic["ip_address"])):
            movers.append((st, wstatic))
        else:
            in_place.append((st, wstatic))

    await _apply_moves(db, scope, movers, by_mac, result, cidr=cidr)

    # Load every in-place reservation's mirror in ONE query. The steady state is
    # this loop's whole point — it writes nothing — so a per-reservation
    # ``db.get`` here would be N round-trips per scope per poll, forever, to
    # establish that there is nothing to do.
    mirrors = await _load_mirrors(db, [st for st, _ in in_place])
    kept_vacated: list[str] = []
    for st, wstatic in in_place:
        changed, mirrored = _apply_wire_fields(st, wstatic)
        if changed:
            result.statics_synced += 1
        # Re-mirror on a change the mirror reflects (the hostname), or when the
        # mirror is missing / points at a dead id — which is exactly the residue
        # the old replace-all left behind, so those installs repair themselves on
        # the next poll, with no operator action and no migration. A steady-state
        # poll hits neither, and so writes nothing at all.
        if mirrored or not _mirror_is_current(scope, st, mirrors.get(st.ip_address_id)):
            await upsert_ipam_for_static(db, scope, st, action="update", kept=kept_vacated)
    _note_kept(result, cidr, kept_vacated)

    # ``by_mac`` now holds every surviving reservation at its final address, so
    # it is the occupancy map a new one has to fit into. A new reservation can
    # only be blocked by a row the absence-delete floor guard declined to remove
    # — same story as a blocked move, and the same answer: report it rather than
    # violate the index and abort the poll.
    occupied = {norm_ip(str(st.ip_address)): st for st in by_mac.values()}
    # #6208 — a permanent delete that ran beside this pull took the reservation
    # off the server after it was read: the wire is the older of the two, and
    # creating it again would bring a deleted address back.
    if creates:
        gone = await _removed_since(db, scope.id, snapshot_at)
        creates = [w for w in creates if norm_mac(str(w["mac_address"])) not in gone]
    for wstatic in creates:
        ip_key = norm_ip(str(wstatic["ip_address"]))
        blocker = occupied.get(ip_key)
        if blocker is not None:
            result.errors.append(
                f"scope {cidr}: reservation {wstatic['mac_address']} cannot be added at "
                f"{wstatic['ip_address']} — {blocker.mac_address} still holds that address "
                f"here; retrying next poll"
            )
            continue
        st = DHCPStaticAssignment(
            scope_id=scope.id,
            ip_address=str(wstatic["ip_address"]),
            mac_address=str(wstatic["mac_address"]),
            client_id=wstatic.get("client_id"),
            hostname=sanitize_hostname_keep_case(wstatic.get("hostname")) or "",
            description=wstatic.get("description") or "",
        )
        db.add(st)
        await db.flush()
        await upsert_ipam_for_static(db, scope, st, action="create")
        occupied[ip_key] = st
        result.statics_synced += 1
    db.add_all(audits)

    # Mirrors were created, moved or deleted above; the caller recounts the
    # subnet and its blocks once, with every other scope's (#3354).
    if result.statics_removed + result.statics_synced != changes_before:
        result.touched_subnet_ids.add(scope.subnet_id)


# The audit row's time is the API's clock, the snapshot's the database's.
_CLOCK_SKEW = timedelta(seconds=5)


async def _scope_removed_since(
    db: AsyncSession, group_id: Any, subnet_id: Any, snapshot_at: datetime
) -> bool:
    """Whether the group's scope on ``subnet_id`` was deleted here since
    ``snapshot_at``: it is in the Trash, or, deleted for good, in the audit log."""
    since = snapshot_at - _CLOCK_SKEW
    trashed = await db.scalar(
        select(DHCPScope.id)
        .where(
            DHCPScope.group_id == group_id,
            DHCPScope.subnet_id == subnet_id,
            DHCPScope.deleted_at > since,
        )
        .limit(1)
        .execution_options(include_deleted=True)
    )
    if trashed is not None:
        return True
    rows = await db.scalars(
        select(AuditLog.old_value).where(
            AuditLog.timestamp > since,
            AuditLog.resource_type == "dhcp_scope",
            AuditLog.action == "delete",
        )
    )
    return any(
        old and old.get("group_id") == str(group_id) and old.get("subnet_id") == str(subnet_id)
        for old in rows
    )


async def _removed_since(db: AsyncSession, scope_id: Any, snapshot_at: datetime) -> set[str]:
    """The MACs of the reservations of ``scope_id`` removed here since
    ``snapshot_at``, from their audit rows: a deleted reservation leaves no
    row."""
    rows = await db.scalars(
        select(AuditLog.old_value).where(
            AuditLog.timestamp > snapshot_at - _CLOCK_SKEW,
            AuditLog.resource_type == "dhcp_static_assignment",
            AuditLog.action == "delete",
        )
    )
    return {
        norm_mac(str(old["mac_address"]))
        for old in rows
        if old and old.get("scope_id") == str(scope_id) and old.get("mac_address")
    }


async def _reservation_domains(
    db: AsyncSession, scope: DHCPScope, wscope: dict[str, Any]
) -> list[str | None]:
    """The domains a reservation name in this scope may be qualified with:
    option 15, and the names the subnet publishes under (#6196)."""
    from app.api.v1.ipam.router import _resolve_effective_dns  # noqa: PLC0415
    from app.models.dns import DNSZone  # noqa: PLC0415
    from app.services.dns.ddns import resolve_effective_ddns  # noqa: PLC0415

    domains: list[str | None] = [
        str((options or {}).get("domain-name") or "")
        for options in (wscope.get("options"), scope.options)
    ]
    subnet = await db.get(Subnet, scope.subnet_id)
    if subnet is None:
        return domains
    domains.append(subnet.domain_name)
    domains.append((await resolve_effective_ddns(db, subnet)).domain_override)
    _, zone_id, _ = await _resolve_effective_dns(db, subnet)
    zone = await db.get(DNSZone, zone_id) if zone_id else None
    if zone is not None:
        domains.append(zone.name)
    return domains


def _dedupe_wire_statics(raw: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """``{normalised mac: wire static}``, dropping unusable and duplicate rows.

    Both keys a reservation is unique on per scope — MAC and address — are
    de-duplicated, because the merge writes against unique indexes on both and a
    wire that claimed the same address twice would abort the poll.
    """
    out: dict[str, dict[str, Any]] = {}
    ips: set[str] = set()
    for wstatic in raw:
        if not wstatic.get("ip_address") or not wstatic.get("mac_address"):
            continue
        mac_key = norm_mac(str(wstatic["mac_address"]))
        ip_key = norm_ip(str(wstatic["ip_address"]))
        if not mac_key or mac_key in out or ip_key in ips:
            continue
        out[mac_key] = wstatic
        ips.add(ip_key)
    return out


def _apply_wire_fields(st: DHCPStaticAssignment, wstatic: dict[str, Any]) -> tuple[bool, bool]:
    """Copy the wire's non-address fields onto ``st``.

    Returns ``(changed, mirrored)`` — the second flag says whether the change is
    one the IPAM mirror (and the DNS records published off it) reflects. Only
    the hostname is: a description or client_id the wire taught us does not move
    a record anywhere, and ``upsert_ipam_for_static`` re-syncs DNS every time it
    runs, on a path that runs on the beat.

    Deliberately excludes the address — re-addressing has to be sequenced against
    the ``(scope, address)`` unique index (see ``_apply_moves``) — but note an
    address change is mirrored too, and its caller always upserts.
    """
    changed = mirrored = False
    hostname = sanitize_hostname_keep_case(wstatic.get("hostname")) or ""
    # Case-insensitive, as DNS compares names (#5335): a reservation typed
    # ``WEB1`` that the server reports back as ``web1`` (or the other way
    # round) is unchanged, so no poll rewrites the case an operator chose.
    if (st.hostname or "").lower() != hostname.lower():
        st.hostname = hostname
        changed = mirrored = True
    for attr, value in (
        ("description", wstatic.get("description") or ""),
        ("client_id", wstatic.get("client_id")),
    ):
        if (getattr(st, attr) or "") != (value or ""):
            setattr(st, attr, value)
            changed = True
    return changed, mirrored


async def _apply_moves(
    db: AsyncSession,
    scope: DHCPScope,
    movers: list[tuple[DHCPStaticAssignment, dict[str, Any]]],
    by_mac: dict[str, DHCPStaticAssignment],
    result: PullLeasesResult,
    *,
    cidr: str,
) -> None:
    """Re-address the reservations the wire says have moved.

    Writing the new addresses one row at a time is not safe: renumbering a scope
    on the server (``A`` takes ``B``'s address, ``B`` takes ``C``'s) hands us a
    wire whose end state is legal but whose every intermediate state is not, and
    the first row to land on an address a not-yet-moved reservation still holds
    violates ``uq_dhcp_static_scope_ip``. That aborts the poll — and the wire
    keeps reporting the same thing, so it aborts every poll after it, forever.

    That index is partial (``WHERE deleted_at IS NULL``), so lift every mover out
    of it, flush, then write the new addresses and put the rows back. The
    interim state lives and dies inside the caller's transaction; no other
    session can observe it, and a mid-flight failure rolls the whole thing back.
    """
    if not movers:
        return

    # A mover whose destination is held by a reservation that is NOT itself
    # moving cannot land, lift or no lift. That means a reservation we chose to
    # keep — the absence-delete floor guard declined to remove it — is sitting on
    # the address. Say so and leave it for a poll with better information.
    moving = {id(st) for st, _ in movers}
    held = {norm_ip(str(st.ip_address)): st for st in by_mac.values()}
    landable: list[tuple[DHCPStaticAssignment, dict[str, Any]]] = []
    for st, wstatic in movers:
        blocker = held.get(norm_ip(str(wstatic["ip_address"])))
        if blocker is not None and blocker is not st and id(blocker) not in moving:
            result.errors.append(
                f"scope {cidr}: reservation {st.mac_address} cannot move to "
                f"{wstatic['ip_address']} — {blocker.mac_address} still holds that "
                f"address here; retrying next poll"
            )
            continue
        landable.append((st, wstatic))
    if not landable:
        return

    # A renumber chain (A takes B's address while B moves on) is mirrored from
    # its far end: B's row must hand what hangs off it to B's new address
    # before A takes the row over (#6025).
    sources = {id(st): norm_ip(str(st.ip_address)) for st, _ in landable}
    # #6208 — the address rows before the reservations are written below, the
    # order an address delete takes them in.
    await lock_reservation_rows(
        db,
        [st.id for st, _ in landable],
        scope.subnet_id,
        [str(wstatic["ip_address"]) for _, wstatic in landable],
    )
    lifted_at = datetime.now(UTC)
    for st, _ in landable:
        st.deleted_at = lifted_at
    await db.flush()

    for st, wstatic in landable:
        st.deleted_at = None
        st.ip_address = str(wstatic["ip_address"])
        _apply_wire_fields(st, wstatic)  # the address already counts as a change
        result.statics_synced += 1
    await db.flush()

    # Mirrors last, once every row is back in the index at its final address:
    # upsert_ipam_for_static re-points the mirror and re-syncs DNS, which is
    # right for a move — the record really did change address.
    # A swap has no far end: its rows change address themselves.
    exchanged: list[AuditLog] = []
    await exchange_mirror_rows(db, scope, [st for st, _ in landable], sources, audits=exchanged)
    kept: list[str] = []
    for st in _far_end_first([st for st, _ in landable], sources):
        await upsert_ipam_for_static(db, scope, st, action="update", kept=kept)
    db.add_all(exchanged)
    _note_kept(result, cidr, kept)


def _far_end_first(
    movers: list[DHCPStaticAssignment], sources: dict[int, str]
) -> list[DHCPStaticAssignment]:
    """``movers`` (already at their new addresses) ordered so one whose new
    address another is leaving comes after that other. A swap has no such
    order and keeps the one given (``exchange_mirror_rows`` has settled it)."""
    leaving = {sources[id(st)]: st for st in movers}
    out: list[DHCPStaticAssignment] = []
    seen: set[int] = set()
    for first in movers:
        chain: list[DHCPStaticAssignment] = []
        st: DHCPStaticAssignment | None = first
        while st is not None and id(st) not in seen:
            seen.add(id(st))
            chain.append(st)
            st = leaving.get(norm_ip(str(st.ip_address)))
        out.extend(reversed(chain))
    return out


async def _load_mirrors(
    db: AsyncSession, statics: list[DHCPStaticAssignment]
) -> dict[Any, IPAddress]:
    """``{ip_address_id: row}`` for every reservation that claims to have a mirror."""
    ids = [st.ip_address_id for st in statics if st.ip_address_id is not None]
    if not ids:
        return {}
    rows = (await db.execute(select(IPAddress).where(IPAddress.id.in_(ids)))).scalars().all()
    return {row.id: row for row in rows}


def _mirror_is_current(scope: DHCPScope, st: DHCPStaticAssignment, row: IPAddress | None) -> bool:
    """Is ``st``'s IPAM mirror present and pointing back at ``st``?

    False for the rows the pre-#620 replace-all stranded (mirror survives, its
    ``static_assignment_id`` names a reservation that no longer exists), and for
    a reservation whose mirror an operator deleted out from under it.
    """
    if row is None:
        return False
    return (
        row.subnet_id == scope.subnet_id
        and norm_ip(str(row.address)) == norm_ip(str(st.ip_address))
        and row.status == "static_dhcp"
        and row.static_assignment_id == str(st.id)
    )


__all__ = ["PullLeasesResult", "pull_leases_from_server"]
