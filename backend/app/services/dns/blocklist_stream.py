"""Rendered block lists, built once and shared by every DNS agent bundle (#4041).

The entries of the lists a response-policy zone draws on are most of what a
bundle render costs: reading, packing, hashing and compressing them. A change
to one record used to pay all of it again, once per server. Here each zone's
entries are rendered once per content and shape into ``dns_blocklist_render``
and every render after that reads only the row's description.

**What makes a stored render current** is its key, a hash of everything the
render reads:

* the entry and exception rows, through ``dns_blocklist_revision``, which the
  database moves by trigger on every write to those two tables (#7245), so no
  writer can forget it: the API, a feed refresh's raw SQL, ``COPY``, a
  cascade, a restore;
* everything else — which lists, in which order, their settings, the zone's
  name and the shape — read from the database by the render itself and hashed
  into the key (:func:`render_key`). :class:`ListSpec` is all of a list the
  build is given, so a setting cannot change the entries without being in it.

An input that is neither would serve agents an old list with no sign:
``tests/test_dns_blocklist_stream_4041.py`` fails when the build reads a table
other than those two.

The revision is read before the entries, so a render holds content at least as
new as its key says; a write landing meanwhile moves the revision, and that key
is never asked for again.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import secrets
import time
import uuid
import zlib
from collections.abc import Awaitable, Callable, Iterator, Sequence
from dataclasses import asdict, dataclass
from typing import Any

import structlog
from sqlalchemy import delete, exists, func, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.models.dns import DNSAgentBundle, DNSBlockListRender, DNSBlockListRevision

logger = structlog.get_logger(__name__)

#: One build at a time, fleet-wide. One lock rather than one per key: a render
#: holds it until it commits and may build several zones, and two renders
#: taking per-key locks in different orders would wait on each other for ever.
_BUILD_LOCK = (0x424C5354, 1)  # "BLST"
#: How often a render waiting for another's build looks again.
_BUILD_POLL_SECONDS = 0.2
#: A wait this long is reported as a failed render, which the sweep retries.
BUILD_WAIT_SECONDS = 900.0

_CHUNK = 64 * 1024


@dataclass(frozen=True)
class ListSpec:
    """What a render reads of one block list, besides its rows."""

    id: uuid.UUID
    name: str
    enabled: bool
    block_mode: str
    sinkhole_ip: str | None

    @classmethod
    def of(cls, bl: Any) -> ListSpec:
        return cls(bl.id, bl.name, bl.enabled, bl.block_mode, bl.sinkhole_ip)


@dataclass(frozen=True)
class Built:
    """What one build produced. ``present`` False: the lists hold no entry, so
    the zone is left out of the bundle. ``wire_gz`` is the zone's ``entries``
    array as the bundle serialises it, ``canon_gz`` the same array as the ETag
    hashes it, both gzipped."""

    present: bool
    exceptions: Sequence[str] = ()
    digest: str | None = None
    rpz_sha256: str | None = None
    wire_gz: bytes | None = None
    canon_gz: bytes | None = None


@dataclass(frozen=True)
class StoredRender:
    """A stored render's description: everything but its bytes."""

    key: str
    present: bool
    exceptions: list[str]
    digest: str | None
    rpz_sha256: str | None


async def list_revision(db: AsyncSession) -> str:
    """The version of the entry and exception rows.

    A value no stored key holds when it cannot be told: no revision row (a
    truncated table), or this transaction has written the lists itself, so a
    later write of its own would not move it again.
    """
    rows = (
        await db.execute(
            select(
                DNSBlockListRevision.revision,
                func.current_setting("spatium.blocklist_changed", True),
            ).order_by(DNSBlockListRevision.revision)
        )
    ).all()
    if not rows or rows[0][1] == "on":
        return "unversioned:" + secrets.token_hex(16)
    return ",".join(str(revision) for revision, _flag in rows)


def render_key(
    *,
    revision: str,
    renderer: int,
    rpz_zone_name: str,
    lists: Sequence[ListSpec],
    packed: bool,
    hashed: bool,
) -> str:
    inputs = {
        "revision": revision,
        # A release may render the same rows another way, and two releases of a
        # rolling upgrade must not take each other's rows.
        "release": [settings.version, renderer],
        "zone": rpz_zone_name,
        "lists": [asdict(spec) for spec in lists],
        "packed": packed,
        "hashed": hashed,
    }
    return hashlib.sha256(json.dumps(inputs, sort_keys=True, default=str).encode()).hexdigest()


async def _lookup(db: AsyncSession, key: str) -> StoredRender | None:
    # FOR KEY SHARE until this render commits: a concurrent :func:`prune` skips
    # a row a render is about to point a bundle at.
    row = (
        await db.execute(
            select(
                DNSBlockListRender.key,
                DNSBlockListRender.present,
                DNSBlockListRender.exceptions,
                DNSBlockListRender.digest,
                DNSBlockListRender.rpz_sha256,
            )
            .where(DNSBlockListRender.key == key)
            .with_for_update(read=True, key_share=True)
        )
    ).one_or_none()
    return None if row is None else StoredRender(*row)


async def get_or_build(
    db: AsyncSession, key: str, build: Callable[[], Awaitable[Built]]
) -> StoredRender:
    """The stored render for ``key``, building it if no render has.

    Of the renders that need the same one at once, one builds and the others
    wait for its commit. The lock is the transaction's, so a build that fails
    frees it with its rollback.
    """
    deadline = time.monotonic() + BUILD_WAIT_SECONDS
    while True:
        stored = await _lookup(db, key)
        if stored is not None:
            return stored
        if await db.scalar(select(func.pg_try_advisory_xact_lock(*_BUILD_LOCK))):
            break
        if time.monotonic() >= deadline:
            raise TimeoutError("waited too long for another render's block list build")
        await asyncio.sleep(_BUILD_POLL_SECONDS)
    # The holder may have committed this very key between the two statements.
    stored = await _lookup(db, key)
    if stored is not None:
        return stored
    started = time.monotonic()
    built = await build()
    await db.execute(
        pg_insert(DNSBlockListRender)
        .values(
            key=key,
            present=built.present,
            exceptions=list(built.exceptions),
            digest=built.digest,
            rpz_sha256=built.rpz_sha256,
            wire_gz=built.wire_gz,
            canon_gz=built.canon_gz,
        )
        .on_conflict_do_nothing(index_elements=["key"])
    )
    logger.info(
        "dns_blocklist_render_built",
        key=key,
        present=built.present,
        gzip_bytes=len(built.wire_gz or b""),
        build_ms=int((time.monotonic() - started) * 1000),
    )
    return StoredRender(key, built.present, list(built.exceptions), built.digest, built.rpz_sha256)


def _inflate(body_gz: bytes) -> Iterator[bytes]:
    """Bounded on both sides: a list compresses twentyfold."""
    inflater = zlib.decompressobj(16 + zlib.MAX_WBITS)
    for offset in range(0, len(body_gz), _CHUNK):
        data = body_gz[offset : offset + _CHUNK]
        while data:
            out = inflater.decompress(data, _CHUNK * 4)
            if out:
                yield out
            data = inflater.unconsumed_tail
    tail = inflater.flush()
    if tail:
        yield tail


async def replay(
    db: AsyncSession,
    key: str,
    hashes: Sequence[Callable[[bytes], None]],
    write: Callable[[bytes], None],
) -> None:
    """Write a stored render's ``entries`` into a bundle that embeds them: the
    ETag form into ``hashes``, the wire form into ``write``."""
    wire_gz, canon_gz = (
        await db.execute(
            select(DNSBlockListRender.wire_gz, DNSBlockListRender.canon_gz).where(
                DNSBlockListRender.key == key
            )
        )
    ).one()
    for chunk in _inflate(canon_gz):
        for update in hashes:
            update(chunk)
    for chunk in _inflate(wire_gz):
        write(chunk)


async def load_for_server(db: AsyncSession, server_id: uuid.UUID, digest: str) -> bytes | None:
    """The gzipped entries with ``digest``, if a stored bundle of this server
    names them."""
    return (
        await db.execute(
            select(DNSBlockListRender.wire_gz)
            .join(DNSAgentBundle, DNSBlockListRender.key == func.any(DNSAgentBundle.blocklist_keys))
            .where(DNSAgentBundle.server_id == server_id, DNSBlockListRender.digest == digest)
            .limit(1)
        )
    ).scalar_one_or_none()


async def prune(db: AsyncSession) -> int:
    """Drop the renders no stored bundle points at.

    Locked first, skipping what a running render holds, then deleted by a
    second statement, which sees every bundle committed before the lock was
    taken.
    """
    unused = ~exists().where(DNSBlockListRender.key == func.any(DNSAgentBundle.blocklist_keys))
    keys = (
        (
            await db.execute(
                select(DNSBlockListRender.key).where(unused).with_for_update(skip_locked=True)
            )
        )
        .scalars()
        .all()
    )
    if not keys:
        return 0
    result = await db.execute(
        delete(DNSBlockListRender)
        .where(DNSBlockListRender.key.in_(keys), unused)
        .execution_options(synchronize_session=False)
    )
    return int(result.rowcount or 0)
