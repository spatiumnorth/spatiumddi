"""Stored DNS agent config bundles (#1111) — what the long-poll serves.

The bundle a DNS agent receives used to be assembled inside the api request
path, once per agent long-poll that observed a change (and once per page
while ops were pending), with peak memory proportional to the group's
record count. It is now rendered once per (server, watermark) — by the
worker, or inline by the api during the migration release — serialised
once in the #958 wire shape, gzip-compressed and stored here; the
long-poll reads one small row per wake and streams the stored bytes when
it answers 200.

Two integers on ``dns_server`` decide whether a stored bundle is current
(``is_current``): ``bundle_dirty_seq`` is bumped in the transaction of
every change that feeds the bundle (``services.dns.bundle_dirty``), and
``bundle_watermark`` is the sequence the newest stored bundle was rendered
at. No assembly and no content hash are involved in that check. The bundle
must also come from a renderer at least as new as the running one
(``bundle_renderer_revision`` against :data:`RENDERER_REVISION`): what the
renderer emits changes between releases, and a bundle from an older renderer
would otherwise be served until something unrelated marked the server.
"""

from __future__ import annotations

import gzip
import json
import struct
import uuid
import zlib
from datetime import datetime
from typing import Any

import structlog
from sqlalchemy import case, delete, func, or_, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.core.versions import canonical_version
from app.models.dns import DNSAgentBundle, DNSServer
from app.services.dns import blocklist_stream

logger = structlog.get_logger(__name__)

RENDERED_BY_WORKER = "worker"
RENDERED_BY_API = "api"

RENDER_STATUS_OK = "ok"
RENDER_STATUS_FAILED = "failed"

# Keys the long-poll splices in per request. Never part of the stored body.
DYNAMIC_KEYS: tuple[str, ...] = ("etag", "pending_record_ops", "pending_ops_remaining")

_MAX_ERROR = 2000

# The revision of what the renderer emits (#1185). Bump it in the same change
# as anything that alters the bundle body for the same database state: the
# body assembly in ``agent_config.render_bundle_body``, a helper it calls, or
# the wire encoding below. ``tests/test_dns_agent_bundle_revision.py`` renders
# a fixed group and fails when the output changes without a bump, because a
# forgotten bump serves the old renderer's bytes after an upgrade.
#
# Compared with ``>=``, never as a release string: a process treats a render
# from its own revision or a newer one as current, so an older process never
# replaces a newer render during a rolling upgrade (which the ``app_version``
# equality check before #1185 did every 30 s), and a release that leaves the
# renderer alone re-renders nothing.
#
# 2 (#1171): every zone copy carries its SOA timers.
# 3 (#1373): a zone's serial left the structural fingerprint of a group
#   without views.
# 4 (#1373): a group's zones are listed by name, not in the order Postgres
#   happened to read them.
# 5 (#1171, #1373): 4 with #1171's later change, which serves a zone's own SOA
#   timers only once the group's last BIND9 agent renders them.
# 6 (#1513): a Technitium server's bundle carries ``svcb_target_rule``, and
#   its SVCB / HTTPS targets the trailing dot migration a3d9e5c17b42 wrote.
# 7 (#1759): a Technitium server's bundle also carries ``name_target_rule``, and
#   its CNAME / DNAME / NS / PTR / MX / SRV / NAPTR targets the trailing dot
#   migration d6b2f81a3c57 wrote.
# 8 (#1523): the bundle ships the NOTIFY fields (server options
#   ``notify_enabled`` / ``also_notify`` / ``allow_notify`` and the zone
#   ``allow_query`` / ``also_notify`` / ``notify_enabled`` overrides).
# 9 (#1786): a BIND9 server's bundle carries ``allow_recursion`` (the agent now
#   renders ``allow-recursion``).
# 10 (#1817): the BIND9 agent renders ``allow_recursion`` literally and its
#   stored default is local + private networks (migration b8e41c7a2d95).
# 11 (#1706): with views, the group's blocklist zone is no longer shipped into
#   a group whose every view already carries the group's lists in its own.
# 12 (#2157): a BIND9 bundle's RPZ zones carry ``rpz_sha256``, the content hash
#   the agent keys its "this RPZ file is unchanged, hard-link it" decision on.
#   Bundles without a blocklist, and every non-BIND9 bundle, are byte-identical
#   to 11's, so the re-render this bump forces moves no ETag for them.
# 13 (#2124): a ``sinkhole`` entry whose list names an address carries
#   ``sinkhole_ip`` (the agent renders it as A + AAAA local data). It is part
#   of the entry, so it is inside ``rpz_sha256`` too.
# 14 (#2264): a BIND9 server's bundle carries a non-default ``allow_query_cache``
#   (the agent now renders ``allow-query-cache``); unchanged for default groups.
# 15 (#2835): the legacy group key in ``tsig_keys`` carries ``loopback: true``,
#   which the BIND9 agent reads to grant that key (alone) the SOA its record ops
#   now carry under ``update-policy``. Unchanged for a group without that key;
#   for one with it the ETag moves once, so every agent re-renders at the
#   upgrade instead of at the group's first change.
# 16 (#3560, #3609): a BIND9 group stored at ``dnssec_validation: yes`` with no
#   trust anchor renders ``auto``, and a stored static root anchor renders as
#   ``initial-key``. Unchanged for every other group; for one in either state
#   the ETag moves once, so a group BIND refused before the upgrade converges at
#   the upgrade instead of at its first change.
# 17 (#3638): a zone pinned to a view renders into that view alone among the
#   operator views, even when one of its records names another view (left by
#   a re-pin or a restore). Unchanged for every other zone; a group holding
#   such a zone stops serving it in the other view at the upgrade instead of
#   at its next change.
# 18 (#4594): every BIND9 bundle's options carry ``query_log_severity``,
#   ``query_log_print_category`` and ``query_log_print_severity``. The ETag
#   moves once at the upgrade for every group.
# 19 (#3567): every bundle's options carry ``recursive_clients``,
#   ``serve_stale_enabled``, ``stale_answer_ttl`` and ``max_stale_ttl``. The
#   ETag moves once at the upgrade for every group.
# 20 (#6418): a blocklist row no DNS server can load is left out of the RPZ
#   zones, and a ``*.name`` exception ships as ``name``. Unchanged for every
#   group whose lists hold only names; for one with such a row the ETag moves,
#   so its agents re-render at the upgrade without anyone editing the list.
# 21: an address entry whose zone index (``%...``) is not a usable interface
#   name is left out. Unchanged for every group without one.
# 22: a blocklist row whose last label is one policy zones read as a trigger
#   (``rpz-ip`` and its kin) is left out. Unchanged for every group without one.
# 23: an ACL or list that a left-out zone-index entry would widen ships as
#   ``none``. Unchanged for every group without one.
# 24: an address in a list that matches clients ships without its zone index
#   instead of being left out, so 23 is only for text that is no address.
# 25: a BIND9 or Technitium bundle says which key the control plane signs zone
#   transfers with (``transfer_key_name``), and the agent grants no other key
#   unless ``allow_transfer`` names it. The ETag moves once for those drivers.
RENDERER_REVISION = 25


def _serves(revision: int | None) -> bool:
    """A render from ``revision`` can be served by this process. NULL is a
    render from before the revision existed, which is stale."""
    return revision is not None and revision >= RENDERER_REVISION


def is_current(server: DNSServer) -> bool:
    """True when the newest stored bundle reflects every change made so far
    and came from this process's renderer revision or a newer one."""
    return (
        server.bundle_watermark is not None
        and server.bundle_watermark >= server.bundle_dirty_seq
        and _serves(server.bundle_renderer_revision)
    )


#: How a body is serialised on the wire. These are Starlette
#: ``JSONResponse.render``'s kwargs, not ``json.dumps``'s defaults (#958):
#: compact separators, raw UTF-8, no bare ``NaN``. ``default=str`` matches
#: what ``_compute_etag`` hashes, so the body and the ETag stay consistent.
#: The streamed render (#1662) encodes each batch of blocklist entries with
#: these same kwargs.
WIRE_JSON: dict[str, Any] = {
    "ensure_ascii": False,
    "allow_nan": False,
    "separators": (",", ":"),
    "default": str,
}

_GZIP_LEVEL = 6


def encode_body(body: Any) -> bytes:
    """Serialise ``body`` (a JSON value — the bundle body, or the ops page)
    exactly as the route sends it on the wire (``WIRE_JSON``)."""
    return json.dumps(body, **WIRE_JSON).encode("utf-8")


def compress_body(body_json: bytes) -> bytes:
    """gzip at rest. ``mtime=0`` keeps the bytes deterministic for one input."""
    return gzip.compress(body_json, compresslevel=_GZIP_LEVEL, mtime=0)


class BodyWriter:
    """A body gzipped as it is written (#1662), so that a render never holds
    the whole of it uncompressed.

    ``finish()`` returns exactly ``compress_body`` of everything written: the
    header ``gzip.compress`` writes for this level and ``mtime=0``, one raw
    deflate stream at the same level (its output does not depend on how the
    input is split), then the CRC-32 and length trailer.
    ``tests/test_dns_agent_bundle_blocklist_stream_1662.py`` pins the bytes.
    """

    _HEADER = gzip.compress(b"", compresslevel=_GZIP_LEVEL, mtime=0)[:10]

    def __init__(self) -> None:
        self._deflate = zlib.compressobj(_GZIP_LEVEL, zlib.DEFLATED, -zlib.MAX_WBITS)
        self._parts: list[bytes] = [self._HEADER]
        self._crc = 0
        self.size = 0

    def write(self, data: bytes) -> None:
        self._crc = zlib.crc32(data, self._crc)
        self.size += len(data)
        out = self._deflate.compress(data)
        if out:
            self._parts.append(out)

    def finish(self) -> bytes:
        self._parts.append(self._deflate.flush())
        self._parts.append(struct.pack("<LL", self._crc, self.size & 0xFFFFFFFF))
        return b"".join(self._parts)


async def current(db: AsyncSession, server: DNSServer) -> DNSAgentBundle | None:
    """The stored bundle at the server's watermark, metadata only (the body
    column is deferred), or ``None`` when nothing current is stored."""
    if not is_current(server):
        return None
    return await newest(db, server)


async def newest(db: AsyncSession, server: DNSServer) -> DNSAgentBundle | None:
    """The newest bundle this release stored for ``server`` (the one at its
    watermark), metadata only, whether or not changes have been committed
    since it was rendered; ``None`` when this release has stored none.

    This, not ``current()``, is what the long-poll serves. Under a write
    storm marks arrive faster than renders finish, so no render is current
    until the writes stop, and serving only a current bundle held every
    agent on its last config for the whole storm: in a 250k-record seed a
    pool failover waited 339 s to leave ``named`` while 74 renders landed
    unserved. A stored render is as safe to serve as a current one: its ops
    page carries only the ops its snapshot covers (``agent_config
    ._covered_by``), so the body reflects every op shipped with it, and what
    committed after it rides the next render. A bundle from an older
    renderer revision is not served (its output may differ from this
    process's); the sweep re-renders it. One from a newer revision is: it is
    what the rest of the rolling upgrade will serve.
    """
    if server.bundle_watermark is None or not _serves(server.bundle_renderer_revision):
        return None
    # populate_existing (#2040): the long-poll calls this once per pass on one
    # session while still holding the previous pass's row, and a newer
    # renderer revision re-renders a watermark IN PLACE (same id, ``store``).
    # Without it the identity map hands back the old ETag and snapshot, so the
    # poll compares against an ETag that no longer exists and the render
    # reaches the agent only at the long-poll timeout.
    return (
        await db.execute(
            select(DNSAgentBundle)
            .where(
                DNSAgentBundle.server_id == server.id,
                DNSAgentBundle.dirty_watermark == server.bundle_watermark,
                DNSAgentBundle.renderer_revision >= RENDERER_REVISION,
            )
            .execution_options(populate_existing=True)
        )
    ).scalar_one_or_none()


async def load_body(db: AsyncSession, bundle: DNSAgentBundle) -> bytes | None:
    """The gzip bytes of one stored bundle — read only when answering 200.

    ``None`` when the row is gone: ``prune`` keeps the newest
    ``dns_agent_bundle_keep_versions`` per server, so two renders that store
    after ``bundle`` was read delete it. The caller serves the newer one.
    """
    return (
        await db.execute(select(DNSAgentBundle.body).where(DNSAgentBundle.id == bundle.id))
    ).scalar_one_or_none()


async def store(
    db: AsyncSession,
    server: DNSServer,
    *,
    dirty_watermark: int,
    snapshot_at: datetime,
    visible_xacts: str | None = None,
    etag: str,
    structural_etag: str,
    ships_ops: bool,
    body_gz: bytes,
    body_bytes: int,
    records: int,
    render_ms: int,
    rendered_by: str,
    packed_blocklists: bool = False,
    stream_shape: bool = False,
    blocklist_keys: list[str] | None = None,
) -> DNSAgentBundle | None:
    """Insert one rendered bundle and mirror it onto the server row.

    ``body_gz`` is the body already compressed (``compress_body``, or a
    ``BodyWriter`` the render streamed it into, #1662) and ``body_bytes`` its
    uncompressed length.

    Returns ``None`` — and writes nothing — when a row for
    ``(server, dirty_watermark)`` from this renderer revision or a newer one
    already exists: a concurrent render (two api replicas building inline, or
    the api racing the worker during the migration release) simply lost, and
    the caller serves the row that won. A row at that watermark from an OLDER
    revision is replaced in place — that is the re-render an upgrade forces —
    and a newer one never is, so the old pods of a rolling upgrade cannot
    undo the new pods' renders. The mirror columns only ever move forward, so a slow
    render that finishes after a newer one cannot roll the served bundle
    back. The render counter is incremented in SQL so it is exact under
    that race.
    """
    # The same spelling GET /version reports (#2354).
    app_version = canonical_version(settings.version, settings.app_version)
    payload: dict[str, Any] = {
        "snapshot_at": snapshot_at,
        "visible_xacts": visible_xacts,
        "etag": etag,
        "structural_etag": structural_etag,
        "ships_ops": ships_ops,
        "body": body_gz,
        "body_bytes": body_bytes,
        "body_gzip_bytes": len(body_gz),
        "records": records,
        "render_ms": render_ms,
        "rendered_by": rendered_by,
        "app_version": app_version,
        "renderer_revision": RENDERER_REVISION,
        "packed_blocklists": packed_blocklists,
        "blocklist_stream": stream_shape,
        "blocklist_keys": blocklist_keys or None,
    }
    insert_stmt = pg_insert(DNSAgentBundle).values(
        id=uuid.uuid4(), server_id=server.id, dirty_watermark=dirty_watermark, **payload
    )
    inserted = (
        await db.execute(
            insert_stmt.on_conflict_do_update(
                constraint="uq_dns_agent_bundle_server_watermark",
                set_={**payload, "built_at": func.now()},
                where=or_(
                    DNSAgentBundle.renderer_revision.is_(None),
                    DNSAgentBundle.renderer_revision < insert_stmt.excluded.renderer_revision,
                ),
            ).returning(DNSAgentBundle.id, DNSAgentBundle.built_at)
        )
    ).one_or_none()
    if inserted is None:
        logger.info(
            "dns_agent_bundle_already_stored",
            server_id=str(server.id),
            watermark=dirty_watermark,
            rendered_by=rendered_by,
        )
        return None
    new_id, built_at = inserted

    # ONE statement for every write to the server row (#2031). A second UPDATE
    # of a row this transaction already updated re-runs the row's foreign-key
    # checks even though no key changed (Postgres fires them whenever the old
    # version is the transaction's own), taking FOR KEY SHARE on the parent
    # rows — the server's group and appliance. A transaction that holds one of
    # those FOR UPDATE and then wants the server row (an agent registration's
    # SOA-timer switch marking the group's bundles at commit, an appliance
    # role save) queues behind the first UPDATE, and the second then queues
    # behind it: 40P01. Written once, the row is only ever locked, never
    # re-checked, so the render never waits on a parent.
    #
    # The render counters always move; the mirror columns only move forward
    # (``advances``), so a slow render that finishes after a newer one cannot
    # roll the served bundle back.
    advances = or_(
        DNSServer.bundle_watermark.is_(None),
        DNSServer.bundle_watermark <= dirty_watermark,
    )

    def _if_advancing(value: Any, column: Any) -> Any:
        return case((advances, value), else_=column)

    await db.execute(
        update(DNSServer)
        .where(DNSServer.id == server.id)
        .values(
            bundle_render_count=DNSServer.bundle_render_count + 1,
            bundle_render_status=RENDER_STATUS_OK,
            bundle_render_error=None,
            bundle_render_at=func.now(),
            bundle_watermark=_if_advancing(dirty_watermark, DNSServer.bundle_watermark),
            bundle_etag=_if_advancing(etag, DNSServer.bundle_etag),
            bundle_built_at=_if_advancing(built_at, DNSServer.bundle_built_at),
            bundle_rendered_by=_if_advancing(rendered_by, DNSServer.bundle_rendered_by),
            bundle_app_version=_if_advancing(app_version, DNSServer.bundle_app_version),
            bundle_renderer_revision=_if_advancing(
                RENDERER_REVISION, DNSServer.bundle_renderer_revision
            ),
            # Caught up: nothing is waiting. Still behind — changes landed
            # while this render ran — restart the clock from now, so the
            # stalled-render alert measures time without a render landing,
            # not the length of a write storm that renders keep up with.
            bundle_dirty_at=_if_advancing(
                case(
                    (DNSServer.bundle_dirty_seq <= dirty_watermark, None),
                    else_=func.now(),
                ),
                DNSServer.bundle_dirty_at,
            ),
        )
    )
    await prune(db, server.id)
    # #4041 — after the bundles, so what only a dropped one named goes too.
    await blocklist_stream.prune(db)
    # The caller's instance must see what SQL just wrote (expire_on_commit is
    # False everywhere, so nothing else would reload it).
    await db.refresh(server)
    logger.info(
        "dns_agent_bundle_stored",
        server_id=str(server.id),
        watermark=dirty_watermark,
        etag=etag,
        structural_etag=structural_etag,
        records=records,
        body_bytes=body_bytes,
        body_gzip_bytes=len(body_gz),
        render_ms=render_ms,
        rendered_by=rendered_by,
    )
    # populate_existing: a re-render by a newer revision REPLACES the row in
    # place (same id), and an instance of the old one may already sit in
    # this session's identity map — returned as-is it would carry the old
    # ETag and snapshot.
    row = await db.get(DNSAgentBundle, new_id, populate_existing=True)
    assert row is not None  # just written in this transaction
    return row


async def prune(db: AsyncSession, server_id: uuid.UUID) -> int:
    """Keep the newest ``dns_agent_bundle_keep_versions`` rows per server, and
    those a confirmation still needs."""
    keep = max(1, int(settings.dns_agent_bundle_keep_versions))
    keepers = (
        select(DNSAgentBundle.id)
        .where(DNSAgentBundle.server_id == server_id)
        .order_by(DNSAgentBundle.dirty_watermark.desc())
        .limit(keep)
    )
    # #7660 — and, for a split-horizon server that says what it runs, the
    # bundle it was last sent and the one it runs: record ops are confirmed
    # against them, and renders can outrun a slow load.
    held = (
        select(DNSAgentBundle.id)
        .join(DNSServer, DNSServer.id == DNSAgentBundle.server_id)
        .where(
            DNSAgentBundle.server_id == server_id,
            DNSAgentBundle.ships_ops.is_(False),
            DNSServer.running_config_etag.is_not(None),
            or_(
                DNSAgentBundle.etag == DNSServer.last_config_etag,
                DNSAgentBundle.etag == DNSServer.running_config_etag,
            ),
        )
        .distinct(DNSAgentBundle.etag)
        .order_by(DNSAgentBundle.etag, DNSAgentBundle.dirty_watermark.desc())
    )
    result = await db.execute(
        delete(DNSAgentBundle).where(
            DNSAgentBundle.server_id == server_id,
            DNSAgentBundle.id.not_in(keepers),
            DNSAgentBundle.id.not_in(held),
        )
    )
    return int(result.rowcount or 0)


async def record_failure(db: AsyncSession, server_id: uuid.UUID, error: str) -> None:
    """A render that raised is visible on the server row, never served.

    Takes the id, not the instance: the caller has just rolled back the
    failed render, and a rollback expires every instance in the session —
    touching ``server.id`` afterwards would lazy-load inside an async
    context and raise, and the failure would never be recorded.
    """
    text = (error or "").strip()[:_MAX_ERROR] or "render failed"
    await db.execute(
        update(DNSServer)
        .where(DNSServer.id == server_id)
        .values(
            bundle_render_status=RENDER_STATUS_FAILED,
            bundle_render_error=text,
            bundle_render_at=func.now(),
        )
    )
    logger.warning("dns_agent_bundle_render_failed", server_id=str(server_id), error=text)


__all__ = [
    "RENDERER_REVISION",
    "WIRE_JSON",
    "BodyWriter",
    "DYNAMIC_KEYS",
    "RENDERED_BY_API",
    "RENDERED_BY_WORKER",
    "RENDER_STATUS_FAILED",
    "RENDER_STATUS_OK",
    "compress_body",
    "current",
    "encode_body",
    "is_current",
    "load_body",
    "prune",
    "record_failure",
    "store",
]
