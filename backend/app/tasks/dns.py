"""DNS background tasks (blocklist feed refresh, agent stale sweep, health checks)."""

from __future__ import annotations

import asyncio
import socket
import uuid
from collections.abc import Iterator, Sequence
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import structlog
from sqlalchemy import delete, func, select, text, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import selectinload

from app.celery_app import celery_app
from app.config import settings
from app.core.agent_wake import dns_group_channel, publish_wake
from app.core.redis_client import make_async_redis
from app.core.safe_fetch import FetchRefusedError, describe_fetch_error, safe_get_text
from app.db import task_connect_args
from app.models.dns import DNSBlockList, DNSBlockListEntry, DNSBlockListException, DNSServer
from app.services.agents.daemon_state import forget_stale_ok
from app.services.dns_blocklist import looks_like_html, parse_feed_detailed
from app.services.feature_modules import is_module_enabled
from app.services.forward_secrets import (
    MASKED_ADDRESS_MESSAGE,
    is_masked_address,
    redact,
    secret_url_in_flight,
    url_display,
)
from app.tasks._system_audit import add_system_audit
from app.tasks.module_gate import module_gated

# If an agent hasn't heartbeat'd in this long, the server is unreachable.
AGENT_STALE_AFTER = timedelta(seconds=120)
# Timeout for a SOA probe against the server.
DNS_PROBE_TIMEOUT = 3.0

logger = structlog.get_logger(__name__)

# Rows per INSERT / DELETE statement in a feed refresh (#1466). Bounds what
# one statement holds in memory; 5000 domains in an ``IN (...)`` stays well
# under asyncpg's 32767 bind-parameter limit.
_FEED_WRITE_BATCH = 5000


def _batched(items: Sequence[str], size: int) -> Iterator[Sequence[str]]:
    for start in range(0, len(items), size):
        yield items[start : start + size]


# Postgres advisory-lock namespace for feed refreshes (#4059). The two-int form
# keeps it from colliding with any other advisory key in the tree.
_REFRESH_LOCK_CLASS = 0x424C4631  # "BLF1"
# Redis key of "refresh this list once more" (#7486): left by a request that
# finds the list busy, taken by the refresh that made it busy.
_REFRESH_AGAIN_KEY = "spatium:blocklist:refresh-again:"
_REFRESH_AGAIN_TTL = 6 * 3600
#: Countdown of a refresh this worker gave up on and queued again.
_REFRESH_REQUEUE_SECONDS = 60
#: Times one refresh starts over because the list changed under it (#7486).
_SETTINGS_ATTEMPTS = 5
#: Tries for the list's row lock, 0.2 s apart, before starting over.
_ROW_LOCK_TRIES = 10
#: ``_refresh_locked``'s answer when nothing was written and it must run again.
_SETTINGS_CHANGED = "settings_changed"


async def _try_lock_list(db: AsyncSession, list_id: str) -> bool:
    """Take the per-list refresh lock, or say another worker holds it.

    A SESSION-level advisory lock: it follows the connection, not the
    transaction (the refresh commits several times), and Postgres drops it
    when the connection dies, so a worker OOM-killed mid-refresh cannot wedge
    the list.
    """
    got = await db.scalar(
        text("SELECT pg_try_advisory_lock(:cls, hashtext(:id))"),
        {"cls": _REFRESH_LOCK_CLASS, "id": list_id},
    )
    return bool(got)


async def _unlock_list(db: AsyncSession, list_id: str) -> None:
    try:
        await db.rollback()  # a failed statement leaves the txn unusable
        await db.execute(
            text("SELECT pg_advisory_unlock(:cls, hashtext(:id))"),
            {"cls": _REFRESH_LOCK_CLASS, "id": list_id},
        )
        await db.commit()
    except Exception as exc:  # noqa: BLE001
        # The engine is disposed right after, which closes the connection and
        # with it the lock; log, never mask the refresh's own outcome.
        logger.warning("blocklist_feed_unlock_failed", list_id=list_id, error=str(exc))


def _queue_again(list_id: str, countdown: int = _REFRESH_REQUEUE_SECONDS) -> None:
    try:
        refresh_blocklist_feed.apply_async(args=[list_id], countdown=countdown)
    except Exception as exc:  # noqa: BLE001
        logger.warning("blocklist_feed_requeue_failed", list_id=list_id, error=str(exc))


async def _set_again_mark(list_id: str, wanted: bool) -> bool | None:
    """Leave the "once more" mark, or take it away. Says whether there was one
    to take (True when leaving it); None when Redis does not answer."""
    client = None
    try:
        client = make_async_redis(
            settings.redis_url, socket_connect_timeout=2.0, socket_timeout=2.0
        )
        key = _REFRESH_AGAIN_KEY + list_id
        if wanted:
            await client.set(key, "1", ex=_REFRESH_AGAIN_TTL)
            return True
        return bool(await client.delete(key))
    except Exception as exc:  # noqa: BLE001
        logger.warning("blocklist_feed_mark_failed", list_id=list_id, error=str(exc))
        return None
    finally:
        if client is not None:
            try:
                await client.aclose()
            except Exception as exc:  # noqa: BLE001
                logger.debug("blocklist_feed_mark_close_failed", error=str(exc))


async def _take_turn(db: AsyncSession, list_id: str, is_retry: bool) -> bool:
    """Take the per-list lock, or see to it that the running refresh is
    followed by another one (#7486).

    A request that arrives while a refresh runs may be for something that
    refresh has already read past, so it must not be dropped. Nor may it wait
    here: a small node has two worker places for all its work. It leaves a
    mark and ends. The mark comes before the second look at the lock, and the
    running refresh looks for it after giving the lock back, so one of the two
    always sees the other. Any number of requests leave one mark.

    A celery retry leaves none. It follows a refresh that failed and gave the
    lock back, so whoever holds the lock began after that and reads all the
    retry would read. With a mark, a feed that fails slowly was downloaded
    without end: each failure queued the marked refresh and a retry, and the
    later of the two left the next mark.
    """
    if await _try_lock_list(db, list_id):
        return True
    if is_retry:
        logger.info("blocklist_feed_retry_not_needed", list_id=list_id)
        return False
    await db.commit()
    marked = await _set_again_mark(list_id, True)
    if await _try_lock_list(db, list_id):
        return True
    if marked is None:
        _queue_again(list_id)
    logger.info("blocklist_feed_refresh_coalesced", list_id=list_id)
    return False


def _feed_settings(bl: DNSBlockList) -> tuple[str | None, str, str]:
    """What decides which entries a refresh of ``bl`` stores."""
    return (bl.feed_url, bl.feed_format, bl.feed_wildcard_mode)


async def _lock_if_unchanged(
    db: AsyncSession, list_id: str, seen: tuple[str | None, str, str]
) -> bool:
    """Row-lock the list for the write of a refresh's outcome, and say whether
    it still reads as ``seen`` (#7486). False: write nothing and start over.

    ``NOWAIT``, because an edit of the list holds this row while it restamps
    entries the refresh has already written: waiting here would deadlock with
    it. Call it before any change to the list object, which a flush would write
    without that care.
    """
    for _ in range(_ROW_LOCK_TRIES):
        try:
            async with db.begin_nested():
                row = (
                    await db.execute(
                        select(
                            DNSBlockList.feed_url,
                            DNSBlockList.feed_format,
                            DNSBlockList.feed_wildcard_mode,
                        )
                        .where(DNSBlockList.id == list_id)
                        .with_for_update(key_share=True, nowait=True)
                    )
                ).one_or_none()
        except DBAPIError as exc:
            if getattr(exc.orig, "sqlstate", None) != "55P03":  # lock_not_available
                raise
            await asyncio.sleep(0.2)
            continue
        return row is not None and tuple(row) == seen
    return False


async def _refresh_until_current(db: AsyncSession, list_id: str) -> dict[str, int | str]:
    """Run the refresh again for as long as the list changes under it (#7486)."""
    for _ in range(_SETTINGS_ATTEMPTS):
        # The list is read after this, which covers every request made so far.
        await _set_again_mark(list_id, False)
        try:
            result = await _refresh_locked(db, list_id)
        except DBAPIError as exc:
            # An edit restamping the same entries; Postgres aborted this side.
            if getattr(exc.orig, "sqlstate", None) != "40P01":
                raise
        else:
            if result["status"] != _SETTINGS_CHANGED:
                return result
        await db.rollback()
        logger.info("blocklist_feed_refresh_restarted", list_id=list_id)
    _queue_again(list_id)
    return {"status": "requeued", "added": 0, "removed": 0}


_ADD_FEED_ENTRIES_SQL = text(
    "INSERT INTO dns_blocklist_entry "
    "(id, list_id, domain, entry_type, source, is_wildcard, reason) "
    "SELECT gen_random_uuid(), :lid, s.domain, 'block', 'feed', s.wild, '' "
    "FROM _blocklist_feed_stage s "
    "WHERE NOT EXISTS (SELECT 1 FROM dns_blocklist_entry e "
    "WHERE e.list_id = :lid AND e.domain = s.domain) "
    "ON CONFLICT (list_id, domain) DO NOTHING"
)


async def _plan_set_apply(db: AsyncSession) -> None:
    """Keep the apply's anti joins hash joins (#4062).

    Against an entry table that is empty and freshly vacuumed (reltuples 0)
    and an unanalysed staging table, Postgres plans ``NOT EXISTS`` as a nested
    loop over a seq scan of the table being filled: quadratic in the feed,
    cancelled at the command timeout with the list left empty. Real
    statistics on the staging table, and no nested loops for the rest of this
    transaction, make it a hash anti join whatever the entry table's stats say.
    """
    await db.execute(text("ANALYZE _blocklist_feed_stage"))
    await db.execute(text("SET LOCAL enable_nestloop = off"))


async def _refuse_feed_refresh(
    db: AsyncSession, bl: DNSBlockList, error: str, event: str
) -> dict[str, int | str]:
    """Record a refused refresh (#3607): error state, entries untouched."""
    if not await _lock_if_unchanged(db, str(bl.id), _feed_settings(bl)):
        return {"status": _SETTINGS_CHANGED, "added": 0, "removed": 0}
    bl.last_sync_status = "error"
    bl.last_sync_error = error
    bl.last_synced_at = datetime.now(UTC)
    await db.commit()
    logger.warning(event, list_id=str(bl.id), list_name=bl.name)
    return {"status": "error", "added": 0, "removed": 0}


async def _refresh_blocklist_feed_async(
    list_id: str, is_retry: bool = False
) -> dict[str, int | str]:
    """Core async logic for refresh_blocklist_feed, reusable from tests."""
    engine = create_async_engine(
        settings.database_url,
        future=True,
        # The apply is a handful of set statements over the whole feed, not
        # row-at-a-time writes (#4062).
        connect_args=task_connect_args(settings.task_db_long_command_timeout),
    )
    session_factory = async_sessionmaker(engine, expire_on_commit=False)

    try:
        async with session_factory() as db:
            # One refresh per list at a time (#4059): a second one, queued by
            # a subscribe followed by Refresh, would hold a second copy of the
            # feed beside the first and could OOM the worker.
            if not await _take_turn(db, list_id, is_retry):
                return {"status": "already_refreshing", "added": 0, "removed": 0}
            try:
                return await _refresh_until_current(db, list_id)
            except (httpx.HTTPError, socket.gaierror):
                raise  # already recorded on the row; Celery retries these
            except Exception as exc:
                # The apply is one transaction, so the rollback leaves the
                # previous entries exactly as they were (#4059); what is
                # added is the failure the operator can see.
                await db.rollback()
                await db.execute(
                    update(DNSBlockList)
                    .where(DNSBlockList.id == list_id)
                    .values(
                        last_sync_status="error",
                        last_sync_error="Refresh failed: unexpected error (see server log)",
                    )
                )
                await db.commit()
                logger.error(
                    "blocklist_feed_refresh_failed",
                    list_id=list_id,
                    error_type=type(exc).__name__,
                )
                raise
            finally:
                await _unlock_list(db, list_id)
                if await _set_again_mark(list_id, False):
                    _queue_again(list_id, countdown=0)
    finally:
        await engine.dispose()


async def _refresh_locked(db: AsyncSession, list_id: str) -> dict[str, int | str]:
    """The refresh proper; the caller holds the per-list lock."""
    # #1068 — the DHCP/DNS subsystem can be switched off wholesale;
    # do no work (and open no driver connections) when it is.
    if not await is_module_enabled(db, "core.dns"):
        return {"status": "disabled"}
    bl = (
        await db.execute(
            select(DNSBlockList)
            .where(DNSBlockList.id == list_id)
            .options(
                selectinload(DNSBlockList.server_groups),
                selectinload(DNSBlockList.views),
            )
        )
    ).scalar_one_or_none()
    if bl is None:
        return {"status": "not_found", "added": 0, "removed": 0}

    # Everything written below belongs to these; see ``_lock_if_unchanged``.
    seen = _feed_settings(bl)
    stale: dict[str, int | str] = {"status": _SETTINGS_CHANGED, "added": 0, "removed": 0}

    if not bl.feed_url:
        if not await _lock_if_unchanged(db, list_id, seen):
            return stale
        bl.last_sync_status = "error"
        bl.last_sync_error = "No feed_url configured"
        bl.last_synced_at = datetime.now(UTC)
        await db.commit()
        return {"status": "error", "added": 0, "removed": 0}

    if is_masked_address(bl.feed_url):
        return await _refuse_feed_refresh(
            db, bl, f"Fetch refused: {MASKED_ADDRESS_MESSAGE}", "blocklist_feed_address_masked"
        )

    # The feed URL is operator-typed and fetched by the control
    # plane, so it goes through the guarded fetch: http/https only,
    # loopback / link-local / metadata refused before the request
    # AND at connect time, every redirect hop re-checked.
    #
    # What lands in ``last_sync_error`` is readable by every
    # dns_blocklist reader, so it is a fixed description of the
    # failure — never the exception text, which can carry the
    # resolved address, a response body, or the URL itself with its
    # credentials. The detail goes to the server log, with the URL
    # reduced to scheme + host. The transient error re-raised below
    # for Celery's retry is safe_fetch's FetchFailedError, whose
    # message carries no URL: Celery writes it into its own retry /
    # failure log lines and the result backend.
    shown_url = url_display(bl.feed_url)
    try:
        with secret_url_in_flight(bl.feed_url):
            feed_text = await safe_get_text(
                bl.feed_url, label="dns_blocklist_feed", timeout=60, refuse_html=True
            )
    except FetchRefusedError as e:
        # Permanent — the same URL gets the same answer; no retry.
        if not await _lock_if_unchanged(db, list_id, seen):
            return stale
        bl.last_sync_status = "error"
        bl.last_sync_error = f"Fetch refused: {e}"
        bl.last_synced_at = datetime.now(UTC)
        await db.commit()
        logger.warning(
            "blocklist_feed_fetch_refused",
            list_id=list_id,
            feed=shown_url,
            reason=str(e),
        )
        return {"status": "error", "added": 0, "removed": 0}
    except (httpx.HTTPError, socket.gaierror) as e:
        # Transient — write the per-row error state then re-raise
        # so Celery's ``autoretry_for`` (configured on the task
        # below) backs off + retries. Issue #219 — pre-fix the
        # broad ``except`` swallowed every exception and the
        # task's ``max_retries=3`` was decorative.
        if not await _lock_if_unchanged(db, list_id, seen):
            return stale
        bl.last_sync_status = "error"
        bl.last_sync_error = f"Fetch failed: {describe_fetch_error(e)}"
        bl.last_synced_at = datetime.now(UTC)
        await db.commit()
        logger.warning(
            "blocklist_feed_fetch_failed",
            list_id=list_id,
            feed=shown_url,
            error_type=type(e).__name__,
            error=redact(str(e), bl.feed_url),
        )
        raise
    except Exception as e:  # noqa: BLE001
        # Permanent (parse error, unexpected shape) — same DB
        # shape but don't bubble; retrying won't help.
        if not await _lock_if_unchanged(db, list_id, seen):
            return stale
        bl.last_sync_status = "error"
        bl.last_sync_error = "Fetch failed: unexpected error (see server log)"
        bl.last_synced_at = datetime.now(UTC)
        await db.commit()
        logger.warning(
            "blocklist_feed_fetch_failed",
            list_id=list_id,
            feed=shown_url,
            error_type=type(e).__name__,
            error=redact(str(e), bl.feed_url),
        )
        return {"status": "error", "added": 0, "removed": 0}

    if looks_like_html(feed_text):
        # #3607: a web page is not a feed. Parsed, it yields zero
        # rules and the refresh would empty the list and report
        # success. Refuse; the existing entries stay.
        return await _refuse_feed_refresh(
            db,
            bl,
            "Feed refused: the URL answered with a web page (HTML), not a data feed "
            "(a login or captive-portal page, a 404 served as 200, or a moved "
            "repository?); the list's entries left as they were.",
            "blocklist_feed_html_refused",
        )
    parsed = parse_feed_detailed(feed_text, bl.feed_format)
    del feed_text  # the raw body is not needed once parsed
    if parsed.format_mismatch:
        # The feed is a different format than the list is set to
        # read (#3531). Storing the parse would swap a good list for
        # junk, so refuse: nothing is written and the existing
        # entries stay.
        if not await _lock_if_unchanged(db, list_id, seen):
            return stale
        bl.last_sync_status = "error"
        bl.last_sync_error = (
            f"Feed appears to be {parsed.format_mismatch} format but the list is "
            f"set to {bl.feed_format}; refresh refused, the list's entries left as they were. "
            f"Change the list's feed format to {parsed.format_mismatch}."
        )
        bl.last_synced_at = datetime.now(UTC)
        await db.commit()
        logger.warning(
            "blocklist_feed_format_mismatch",
            list_id=list_id,
            list_name=bl.name,
            configured=bl.feed_format,
            detected=parsed.format_mismatch,
        )
        return {"status": "error", "added": 0, "removed": 0}
    domains = parsed.domains  # deduped by the parser
    # Entries whose reach the rule itself fixes (#4037): never follow the
    # list's subdomain setting.
    literals = parsed.literal_domains
    wildcard_mode = bl.feed_wildcard_mode

    # #3607: a feed that parses to nothing is how an empty file, a
    # blank answer or an unrecognisable body looks. Replacing a
    # populated list with it would drop every feed entry, so refuse
    # when the list has feed entries; a first refresh of a genuinely
    # empty feed is allowed and reported below.
    feed_empty = not domains and not literals and not parsed.exceptions
    if feed_empty:
        had_feed_entries = await db.scalar(
            select(func.count())
            .select_from(DNSBlockListEntry)
            .where(DNSBlockListEntry.list_id == bl.id, DNSBlockListEntry.source == "feed")
        )
        if had_feed_entries:
            return await _refuse_feed_refresh(
                db,
                bl,
                "Feed refused: it contained no rules (empty, or only comments) but the "
                f"list has {had_feed_entries} feed entries; the list's entries left as "
                "they were.",
                "blocklist_feed_empty_refused",
            )

    # A `*.`-prefixed feed is DECLARING it means "and every
    # subdomain" — as is every adblock `||name^` rule, which is
    # counted the same way (#2123). Honouring an apex-only list setting against such
    # a feed is the operator's call, but doing it silently would
    # leave them wondering why subdomains still resolve.
    if wildcard_mode == "never" and parsed.wildcard_count:
        logger.warning(
            "blocklist_feed_wildcard_intent_overridden",
            list_id=list_id,
            list_name=bl.name,
            wildcard_lines=parsed.wildcard_count,
            detail=(
                "This feed publishes wildcard syntax, but the list is "
                "set to apex-only, so subdomains of its entries are "
                "NOT blocked. Enable 'Block subdomains' on the list if "
                "that is not intended."
            ),
        )

    # The diff runs in Postgres, not in worker memory (#1466, #4059). The
    # parsed domains are staged into a transaction-local temp table in
    # batches and the add / remove are set statements against it, so the
    # existing entries are never read into Python at all (the previous
    # sets-of-everything held the feed 4-5 times over: parsed list, set,
    # existing set, to_add, sorted(to_add)). #1466 removed the one-ORM-
    # entity-per-entry cost; this removes the rest.
    #
    # Every existing domain counts, not only feed rows: the list is unique on
    # (list_id, domain), so a feed domain the operator already added by hand
    # is skipped (NOT EXISTS), not inserted — that insert failed the whole
    # refresh on the constraint.
    #
    # All of it, and the bookkeeping below, is ONE transaction committed at
    # the end: a refresh killed or failing part-way rolls back to the
    # previous entries instead of leaving the list half-written or empty.
    # Holds off a delete of the list, which the inserts below would meet as a
    # foreign-key error; edits of its settings go on. Gone already: start over,
    # which finds no list.
    held = await db.scalar(
        select(DNSBlockList.id)
        .where(DNSBlockList.id == bl.id)
        .with_for_update(read=True, key_share=True)
    )
    if held is None:
        return stale
    await db.execute(text("DROP TABLE IF EXISTS _blocklist_feed_stage"))
    await db.execute(
        text(
            "CREATE TEMP TABLE _blocklist_feed_stage "
            "(domain text NOT NULL, literal boolean NOT NULL, wild boolean NOT NULL) "
            "ON COMMIT DROP"
        )
    )
    stage_insert = text(
        "INSERT INTO _blocklist_feed_stage (domain, literal, wild) VALUES (:d, :l, :w)"
    )
    literal_set = set(literals)
    # Per entry (#4190): ``always`` / ``never`` are the list's override;
    # ``by_syntax`` takes what each line's own syntax said. A literal entry
    # (``|name^`` / ``.name^``) fixes its own reach and is never a wildcard.
    wild_syntax = parsed.wildcard_domains

    def _wild(d: str) -> bool:
        if wildcard_mode == "always":
            return True
        return wildcard_mode != "never" and d in wild_syntax

    for batch in _batched([d for d in domains if d not in literal_set], _FEED_WRITE_BATCH):
        await db.execute(stage_insert, [{"d": d, "l": False, "w": _wild(d)} for d in batch])
    for batch in _batched(literals, _FEED_WRITE_BATCH):
        await db.execute(stage_insert, [{"d": d, "l": True, "w": False} for d in batch])
    domains.clear()  # staged; the parsed copies are no longer needed
    wild_syntax.clear()
    literals.clear()
    literal_set.clear()
    # A statement planned against an unanalysed temp table, or against an
    # entry table that is empty and freshly vacuumed (reltuples 0), picks a
    # nested-loop anti join that is quadratic in the feed and ran past the
    # command timeout (#4062). Real statistics on the staging table plus no
    # nested loops inside this transaction keep it a hash anti join.
    await _plan_set_apply(db)

    add_result = await db.execute(_ADD_FEED_ENTRIES_SQL, {"lid": bl.id})
    n_added = int(getattr(add_result, "rowcount", 0) or 0)
    remove_result = await db.execute(
        text(
            "DELETE FROM dns_blocklist_entry e "
            "WHERE e.list_id = :lid AND e.source = 'feed' "
            "AND NOT EXISTS (SELECT 1 FROM _blocklist_feed_stage s WHERE s.domain = e.domain)"
        ),
        {"lid": bl.id},
    )
    n_removed = int(getattr(remove_result, "rowcount", 0) or 0)
    # Feed rows keep their row when the feed's reach for them changes (a
    # ``|name^`` / ``.name^`` rule, #4037; a list moved to ``by_syntax`` or a
    # feed that now says ``*.name``, #4190), so a stale wildcard flag is
    # restamped to what this refresh decided.
    restamp_result = await db.execute(
        text(
            "UPDATE dns_blocklist_entry e SET is_wildcard = s.wild "
            "FROM _blocklist_feed_stage s "
            "WHERE e.list_id = :lid AND e.source = 'feed' AND e.domain = s.domain "
            "AND e.is_wildcard IS DISTINCT FROM s.wild"
        ),
        {"lid": bl.id},
    )
    n_restamped = int(getattr(restamp_result, "rowcount", 0) or 0)

    # The feed's own exceptions (adblock ``@@||name^``, #2123). Same
    # diff as the entries, on ``source``: an exception the operator
    # added by hand is never removed by a refresh, and one the feed
    # also lists is left as the operator's row. Before #2123 they
    # were dropped, so a name the feed said not to block stayed
    # blocked by any broader rule or other list that covered it.
    feed_exceptions = set(parsed.exceptions)
    exc_feed_existing: set[str] = set()
    exc_other_existing: set[str] = set()
    exc_rows = await db.execute(
        select(DNSBlockListException.domain, DNSBlockListException.source).where(
            DNSBlockListException.list_id == bl.id
        )
    )
    for domain, source in exc_rows.tuples():
        (exc_feed_existing if source == "feed" else exc_other_existing).add(domain)
    exc_to_add = feed_exceptions - exc_feed_existing - exc_other_existing
    exc_to_remove = exc_feed_existing - feed_exceptions
    for batch in _batched(sorted(exc_to_add), _FEED_WRITE_BATCH):
        await db.execute(
            pg_insert(DNSBlockListException).on_conflict_do_nothing(
                index_elements=["list_id", "domain"]
            ),
            [
                {
                    "list_id": bl.id,
                    "domain": d,
                    "reason": "Exception rule in the feed",
                    "source": "feed",
                }
                for d in batch
            ],
        )
    for batch in _batched(sorted(exc_to_remove), _FEED_WRITE_BATCH):
        await db.execute(
            delete(DNSBlockListException)
            .where(
                DNSBlockListException.list_id == bl.id,
                DNSBlockListException.source == "feed",
                DNSBlockListException.domain.in_(batch),
            )
            .execution_options(synchronize_session=False)
        )
    # The entries are staged and applied but not committed. Keep them only if
    # the list still asks for what they were built from (#7486).
    if not await _lock_if_unchanged(db, list_id, seen):
        return stale

    # What the feed carried that the list does not enforce (#2123, #3531).
    skipped = parsed.skipped.as_dict() if parsed.skipped else None
    bl.feed_parse_skipped = skipped
    if skipped and sum(skipped.values()):
        logger.info(
            "blocklist_feed_rules_skipped",
            list_id=list_id,
            list_name=bl.name,
            **skipped,
        )

    # Recompute count — plain COUNT, no arithmetic on top: the
    # inserts and deletes above already ran in this transaction, so
    # the result ALREADY reflects them. Adding the insert count on top
    # double-counted every row on a first sync — a 16k-domain feed
    # reported 33k (#878).
    bl.entry_count = int(
        await db.scalar(
            select(func.count())
            .select_from(DNSBlockListEntry)
            .where(DNSBlockListEntry.list_id == bl.id)
        )
        or 0
    )
    bl.last_synced_at = datetime.now(UTC)
    bl.last_success_at = bl.last_synced_at
    bl.last_sync_status = "success"
    bl.last_sync_error = None
    if feed_empty:
        # Allowed (nothing to lose), but said out loud (#3607).
        bl.last_sync_error = "Feed contained no rules; the list is empty."
        logger.warning("blocklist_feed_empty", list_id=list_id, list_name=bl.name)

    # Groups whose rendered config folds in this blocklist: groups it's
    # assigned to directly, plus the owning groups of any views it's
    # assigned to. Resolved before commit off the eager-loaded
    # relationships (no lazy access in async); published after.
    wake_group_ids: set[str] = {str(sg.id) for sg in bl.server_groups}
    wake_group_ids.update(str(v.group_id) for v in bl.views if v.group_id is not None)
    feed_changed = bool(n_added or n_removed or n_restamped or exc_to_add or exc_to_remove)

    # The entries went in and out through Core INSERT / DELETE, which
    # the bundle_dirty listener never sees (it watches the ORM unit of
    # work), so without this the agents kept serving the old list
    # until some unrelated edit marked them. Blocklists are a global
    # bundle input there too, hence everyone; nothing to mark when the
    # set did not change.
    if feed_changed:
        from app.services.dns.bundle_dirty import mark_bundles_dirty

        await mark_bundles_dirty(db, everyone=True)
        # A feed refresh that changed the entry set is a mutation of the
        # effective blocklist (non-negotiable #4, #1257): one summary row
        # per list per refresh, counts only.
        add_system_audit(
            db,
            action="dns-blocklist-feed-refresh",
            resource_type="dns_blocklist",
            resource_id=str(bl.id),
            resource_display=bl.name,
            new_value={
                "added": n_added,
                "removed": n_removed,
                "exceptions_added": len(exc_to_add),
                "exceptions_removed": len(exc_to_remove),
                "entry_count": bl.entry_count,
            },
        )

    await db.commit()

    # Worker process — no request collector, so publish directly AFTER
    # commit, and only when the entry set actually changed (otherwise
    # the effective blocklist is identical and the bundle ETag is
    # unchanged, making a wake a wasted no-op rebuild).
    if feed_changed:
        for gid in wake_group_ids:
            await publish_wake(dns_group_channel(gid))

    logger.info(
        "blocklist_feed_refreshed",
        list_id=list_id,
        added=n_added,
        removed=n_removed,
        exceptions_added=len(exc_to_add),
        exceptions_removed=len(exc_to_remove),
    )
    return {
        "status": "success",
        "added": n_added,
        "removed": n_removed,
    }


@celery_app.task(
    name="app.tasks.dns.refresh_blocklist_feed",
    bind=True,
    autoretry_for=(httpx.HTTPError, socket.gaierror),
    retry_backoff=True,
    retry_backoff_max=300,
    retry_jitter=True,
    max_retries=3,
    # Ack on receipt, overriding the global ``task_acks_late`` (#1466). With
    # late ack + ``task_reject_on_worker_lost``, a refresh that takes its
    # worker down stays unacked and the broker hands it to the next worker
    # after the visibility timeout — one OOM kill per hour, indefinitely,
    # each one losing whatever else that worker was running. A lost refresh
    # costs nothing: it is idempotent and the operator's Refresh re-queues it.
    # ``autoretry_for`` is unaffected — a retry publishes a new message.
    acks_late=False,
)
def refresh_blocklist_feed(self: Any, list_id: str) -> dict[str, int | str]:
    """Fetch feed_url, parse as hosts/domain/adblock list, sync entries with source=feed.

    Idempotent — safe to retry. Only manages entries with source="feed"; manual
    entries added by users are never touched.

    Issue #219 — ``autoretry_for=(httpx.HTTPError, socket.gaierror)`` +
    exponential backoff so transient feed-fetch failures retry up to 3
    times instead of giving up on the first hiccup. The async core
    re-raises those two classes after persisting the per-row error
    state to the DB; other exceptions stay swallowed (no retry —
    parse-shape failures don't get fixed by retrying).
    """
    logger.info("refresh_blocklist_feed_started", list_id=list_id)
    return asyncio.run(_refresh_blocklist_feed_async(list_id, is_retry=self.request.retries > 0))


# ── Agent stale-sweep ──────────────────────────────────────────────────────────

AGENT_STALE_AFTER_SECONDS = 90  # 3× heartbeat interval per DNS_AGENT.md §4


async def _dns_agent_stale_sweep_async() -> dict[str, int]:
    """Mark agents stale when no heartbeat seen for AGENT_STALE_AFTER_SECONDS,
    re-elect a primary in any group left without one (#2276), and start the
    removal of a server again that has not come to its end (#6943).

    Idempotent — only flips status for servers whose status is currently
    'active' but whose last_seen_at is beyond the threshold.
    """
    from datetime import timedelta

    from app.models.dns import DNSServer

    engine = create_async_engine(
        settings.database_url, future=True, connect_args=task_connect_args()
    )
    session_factory = async_sessionmaker(engine, expire_on_commit=False)
    try:
        async with session_factory() as db:
            # #1068 — the DHCP/DNS subsystem can be switched off wholesale;
            # do no work (and open no driver connections) when it is.
            if not await is_module_enabled(db, "core.dns"):
                # Typed dict[str, int] — a "status" string would not type
                # check, and zero marked is the honest count anyway.
                return {"marked_unreachable": 0, "primaries_healed": 0}
            cutoff = datetime.now(UTC) - timedelta(seconds=AGENT_STALE_AFTER_SECONDS)
            # Issue #182: paused servers are deliberately offline —
            # don't trip the heartbeat-stale state transition for them.
            # The Maintenance chip in the UI is the operator-meaningful
            # indicator while they're paused.
            res = await db.execute(
                update(DNSServer)
                .where(
                    DNSServer.status == "active",
                    DNSServer.last_seen_at.isnot(None),
                    DNSServer.last_seen_at < cutoff,
                    DNSServer.maintenance_mode.is_(False),
                )
                .values(status="unreachable")
                .returning(DNSServer.id)
            )
            changed = len(res.all())
            # #2961 — an agent that has stopped heartbeating can no longer
            # vouch for ``ok``: NULL (unknown) instead of a stale green. Only
            # ``ok`` goes; a ``degraded`` (including the supervisor's own
            # verdicts) is a failure still standing. Covers every server read
            # unreachable, not just the ones flipped this tick.
            await db.execute(
                update(DNSServer)
                .where(
                    DNSServer.status == "unreachable",
                    DNSServer.last_seen_at.isnot(None),
                    DNSServer.last_seen_at < cutoff,
                    DNSServer.maintenance_mode.is_(False),
                    DNSServer.daemon_status == "ok",
                )
                .values(daemon_status=None, daemon_reason=None, daemon_status_since=None)
            )
            # #2276 — self-heal a group left with servers and no primary (its
            # primary deleted on a build that did not re-elect). Idempotent;
            # rides this 60 s sweep rather than a beat entry of its own.
            from app.services.dns.record_ops import heal_primaryless_groups

            healed_groups: list = []
            healed = await heal_primaryless_groups(db, healed_groups)
            # #2654 — a re-enabled server's owed re-render, still waiting for
            # ingest reports that never came, goes ahead now. The bump marks
            # its bundle dirty; the render that follows wakes the agent.
            from app.services.dns.server_resync import force_overdue_resyncs

            resynced = await force_overdue_resyncs(db)
            await db.commit()
            # #6943: a server marked for removal whose task was never started
            # (the broker was away) or failed would stay "Removing…" for good.
            from app.services.dns.server_removal import overdue_removals, start_removals

            overdue = await overdue_removals(db)
            if overdue:
                logger.warning("dns_server_removal_overdue", servers=[str(sid) for sid in overdue])
                await start_removals(overdue)
            if resynced:
                logger.info(
                    "dns_zone_resync_ingest_wait_expired",
                    servers=[str(s.id) for s in resynced],
                )
            if healed_groups:
                from app.core.agent_wake import dns_group_channel, publish_wake

                await publish_wake(*(dns_group_channel(g) for g in healed_groups))
            if changed:
                logger.info("dns_agent_stale_sweep", marked_unreachable=changed)
            return {"marked_unreachable": changed, "primaries_healed": healed}
    finally:
        await engine.dispose()


@celery_app.task(name="app.tasks.dns.agent_stale_sweep")
@module_gated("core.dns")
def agent_stale_sweep() -> dict[str, int]:
    """Celery beat task — runs every 60s, flips stale agents to 'unreachable'."""
    return asyncio.run(_dns_agent_stale_sweep_async())


# ── Agentless record-op retry sweep (#1538) ────────────────────────────────


async def _agentless_op_retry_sweep_async() -> dict[str, int]:
    """Replay due agentless record ops that a transient provider error
    rescheduled. Agentless servers have no agent heartbeat to drain their
    op queue, so this beat sweep is what makes the #1232 retry budget real
    for them."""
    from app.services.dns.record_ops import apply_pending_agentless_ops

    engine = create_async_engine(
        settings.database_url, future=True, connect_args=task_connect_args()
    )
    session_factory = async_sessionmaker(engine, expire_on_commit=False)
    try:
        async with session_factory() as db:
            if not await is_module_enabled(db, "core.dns"):
                return {"applied": 0, "rescheduled": 0, "skipped": 0}
            counts = await apply_pending_agentless_ops(db)
            await db.commit()
            return counts
    finally:
        await engine.dispose()


@celery_app.task(name="app.tasks.dns.agentless_op_retry_sweep")
@module_gated("core.dns")
def agentless_op_retry_sweep() -> dict[str, int]:
    """Celery beat task — runs every 60s, replays due agentless record ops."""
    return asyncio.run(_agentless_op_retry_sweep_async())


async def _probe_server_soa(host: str, port: int) -> bool:
    """Send an SOA query for "." to ``host:port`` using ``dnspython``.

    Returns True if any response is received, False otherwise. Kept deliberately
    minimal — a deep health driver for BIND9 lives in the Wave 2
    driver abstraction layer.
    """
    try:
        import dns.asyncquery
        import dns.message
        import dns.rdatatype
    except ImportError:  # dnspython optional — treat as unreachable
        logger.warning("dns_probe_dnspython_missing")
        return False

    try:
        msg = dns.message.make_query(".", dns.rdatatype.SOA)
        # Resolve hostname if needed (a.k.a. "10.0.0.5" also works)
        try:
            ip = socket.gethostbyname(host)
        except OSError:
            ip = host
        await dns.asyncquery.udp(msg, ip, port=port, timeout=DNS_PROBE_TIMEOUT)
        return True
    except Exception as exc:  # noqa: BLE001 — any failure = unreachable
        logger.debug("dns_probe_failed", host=host, port=port, error=str(exc))
        return False


async def _check_health(server_id: uuid.UUID) -> None:
    # Per-task engine — the shared AsyncSessionLocal binds to the first event
    # loop that touches it, which turns into "Future attached to a different
    # loop" errors when multiple Celery tasks share a worker. See the matching
    # pattern in ``app.tasks.dns_pull`` / ``app.tasks.dhcp_pull_leases``.
    engine = create_async_engine(
        settings.database_url, future=True, connect_args=task_connect_args()
    )
    session_factory = async_sessionmaker(engine, expire_on_commit=False)
    try:
        async with session_factory() as db:
            # #1068 — the DHCP/DNS subsystem can be switched off wholesale;
            # do no work (and open no driver connections) when it is.
            if not await is_module_enabled(db, "core.dns"):
                return
            from app.drivers.dns import get_driver, is_agentless  # noqa: PLC0415

            server = await db.get(DNSServer, server_id)
            if server is None:
                logger.info("dns_health_server_missing", server_id=str(server_id))
                return

            now = datetime.now(UTC)

            # User-disabled servers don't get probed — we set status="disabled"
            # so the UI can surface the explicit "not our doing" state instead
            # of flapping to "unreachable" because we stopped poking it.
            if not server.is_enabled:
                server.status = "disabled"
                server.last_health_check_at = now
                await db.commit()
                return

            # Issue #182 — a paused (maintenance) server is intentionally
            # offline: leave its status alone, as the DHCP health task does.
            if server.maintenance_mode:
                server.last_health_check_at = now
                await db.commit()
                logger.info(
                    "dns_health_skipped_maintenance",
                    server_id=str(server_id),
                    host=server.host,
                )
                return

            new_status: str
            health_detail: str | None = None

            if is_agentless(server.driver):
                # #4808 — end the read transaction before the network call: a
                # host that answers nothing would hold it open (``idle in
                # transaction``) for the whole probe timeout. The row stays
                # readable (``expire_on_commit=False``); the result is written
                # by a fresh session below.
                await db.commit()
            else:
                # Agent-based (#2314): judge freshness by ``last_seen_at``,
                # which only the agent's heartbeat writes. The task's own
                # ``last_health_check_at`` stamp must never count as a
                # heartbeat, or an active server renews its own freshness
                # forever. A stale agent stays ``unreachable`` even when
                # named still answers SOA (a wedged agent is not healthy);
                # the SOA probe is only the fallback for a server whose agent
                # has never reported in.
                last_seen = server.last_seen_at
                if last_seen is None:
                    # The SOA probe is a (bounded) network call too.
                    await db.commit()
                    reachable = await _probe_server_soa(server.host, server.port)
                    new_status = "active" if reachable else "unreachable"
                elif (now - last_seen) <= AGENT_STALE_AFTER:
                    new_status = "active"
                else:
                    new_status = "unreachable"
                    forget_stale_ok(server)  # #2961
                if last_seen is not None:
                    server.status = new_status
                    server.last_health_check_at = now
                    await db.commit()
                    logger.info(
                        "dns_health_checked",
                        server_id=str(server_id),
                        driver=server.driver,
                        agentless=False,
                        status=new_status,
                        host=server.host,
                        detail=None,
                    )
                    return

        # Agentless, or an agent that never reported in: probe with no
        # session open, then write the result in a fresh one.
        if is_agentless(server.driver):
            # Agentless drivers have no heartbeat — the control plane has
            # to do the poking. Cloud drivers and ``technitium_api`` check
            # the API they are driven through (``health_check`` on
            # ``CloudDNSDriverBase``, #1455); ``windows_dns`` doesn't
            # implement one yet and falls back to the raw SOA probe.
            try:
                driver = get_driver(server.driver)
                health_check = getattr(driver, "health_check", None)
                if callable(health_check):
                    ok, health_detail = await health_check(server)
                else:
                    ok = await _probe_server_soa(server.host, server.port)
                new_status = "active" if ok else "unreachable"
            except Exception as exc:  # noqa: BLE001 — surface any driver error
                new_status = "unreachable"
                logger.warning(
                    "dns_health_driver_probe_failed",
                    server_id=str(server_id),
                    driver=server.driver,
                    host=server.host,
                    error=str(exc),
                )

        async with session_factory() as db:
            # Deleted, disabled or paused while the probe ran: drop the result.
            fresh = await db.get(DNSServer, server_id)
            if fresh is None or not fresh.is_enabled or fresh.maintenance_mode:
                return
            if not is_agentless(fresh.driver):
                # Never-reported agent: a heartbeat that landed during the
                # probe is the better evidence, so it wins.
                if fresh.last_seen_at is not None:
                    return
            fresh.status = new_status
            fresh.last_health_check_at = datetime.now(UTC)
            await db.commit()

            logger.info(
                "dns_health_checked",
                server_id=str(server_id),
                driver=fresh.driver,
                agentless=is_agentless(fresh.driver),
                status=new_status,
                host=fresh.host,
                detail=health_detail,
            )
    finally:
        await engine.dispose()


@celery_app.task(
    name="app.tasks.dns.check_dns_server_health",
    bind=True,
    max_retries=3,
    acks_late=True,
)
def check_dns_server_health(self: object, server_id: str) -> None:  # type: ignore[type-arg]
    """Celery entry point for a single-server health check. Idempotent."""
    try:
        asyncio.run(_check_health(uuid.UUID(server_id)))
    except Exception as exc:  # noqa: BLE001
        logger.warning("dns_health_check_error", server_id=server_id, error=str(exc))
        raise self.retry(exc=exc, countdown=30) from exc  # type: ignore[attr-defined]


async def _enqueue_all() -> None:
    engine = create_async_engine(
        settings.database_url, future=True, connect_args=task_connect_args()
    )
    session_factory = async_sessionmaker(engine, expire_on_commit=False)
    try:
        async with session_factory() as db:
            # #1068 — the DHCP/DNS subsystem can be switched off wholesale;
            # do no work (and open no driver connections) when it is.
            if not await is_module_enabled(db, "core.dns"):
                return
            result = await db.execute(select(DNSServer.id))
            ids = [str(row[0]) for row in result.all()]
    finally:
        await engine.dispose()
    for sid in ids:
        check_dns_server_health.delay(sid)


@celery_app.task(name="app.tasks.dns.check_all_dns_servers_health", bind=True)
@module_gated("core.dns")
def check_all_dns_servers_health(self: object) -> None:  # type: ignore[type-arg]
    """Fan-out task: enqueue one health check per registered DNS server.

    Scheduled every 60s by Celery Beat — see ``app.celery_app.beat_schedule``.
    """
    asyncio.run(_enqueue_all())
