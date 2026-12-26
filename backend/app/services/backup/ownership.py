"""Which archives a destination of this install made (#6578).

Retention lists a destination and deletes what is past its number. The
place it lists may also hold the archives of another destination, or of
another install, so the name of every archive written for a destination
ends in an owner tag and retention counts and deletes only the archives
that carry its own. A name is all every destination type can list without
downloading.

The tag is an HMAC, under this install's ``SECRET_KEY``, of the
destination's id and the identity of the PostgreSQL cluster. A restore
brings the destination rows along (the ids included) but neither of the
other two: ``SECRET_KEY`` comes from the environment, the cluster identity
from ``initdb``. So a second server holding a restored copy computes other
tags, also when its ``.env`` was copied from the first. The same install
restoring its own archive computes the same ones.

Whatever changes either input (a rotated ``SECRET_KEY``, a new database
cluster) leaves the older archives without an owner, which keeps them.
The one case the tag cannot tell apart is a byte-for-byte clone of a whole
machine, which has both.

An archive without a matching tag (older release, manual download,
renamed, another writer) belongs to nobody here and is never pruned by
retention. The ones with no tag at all can be deleted by an admin, who is
shown their names first (:func:`is_unmarked_backup`).
"""

from __future__ import annotations

import hashlib
import hmac
import re
from collections.abc import Sequence
from typing import Any

import structlog
from sqlalchemy import text

from app.config import settings
from app.services.backup.targets.base import (
    ARCHIVE_NAME_RE,
    ArchiveListing,
    is_pre_restore_archive,
)

logger = structlog.get_logger(__name__)

DATABASE_IDENTITY_SQL = "SELECT system_identifier FROM pg_control_system()"

_TAG_RE = re.compile(r"-own-([0-9a-f]{16})\.zip$")
_SAFETY_DUMP_SCOPE = "pre-restore"


def tag_of(filename: str) -> str | None:
    """The owner tag an archive name ends in, or None."""
    match = _TAG_RE.search(filename)
    return match.group(1) if match else None


def is_unmarked_backup(filename: str) -> bool:
    """A backup archive with no owner tag at all: from a release before the
    tags, or copied in by hand. Never a safety dump, and never another
    destination's or install's, which carry theirs."""
    return (
        ARCHIVE_NAME_RE.match(filename) is not None
        and not is_pre_restore_archive(filename)
        and tag_of(filename) is None
    )


def with_tag(filename: str, tag: str) -> str:
    """``filename`` (``….zip``) with the owner tag put before the suffix."""
    return f"{filename.removesuffix('.zip')}-own-{tag}.zip"


def owner_tag(scope: str, database_identity: str) -> str:
    message = f"spatiumddi:backup-owner:v1:{database_identity}:{scope}"
    return hmac.new(settings.secret_key.encode(), message.encode(), hashlib.sha256).hexdigest()[:16]


async def database_identity(db: Any) -> str:
    """The PostgreSQL cluster's identifier, or "" where it cannot be read.

    A server that refuses the function leaves the tag resting on the key
    alone. A read that fails once only gives a tag that matches nothing
    else, so nothing is deleted on the strength of it.
    """
    try:
        # A savepoint: a refused statement must not abort the caller's
        # transaction, which still has the run to record.
        async with db.begin_nested():
            return str((await db.execute(text(DATABASE_IDENTITY_SQL))).scalar_one())
    except Exception as exc:  # noqa: BLE001
        logger.warning("backup_database_identity_unavailable", error=str(exc)[:200])
        return ""


async def target_tag(db: Any, target_id: Any) -> str:
    """The tag of the archives destination ``target_id`` of this install writes."""
    return owner_tag(f"target:{target_id}", await database_identity(db))


async def safety_dump_tag(db: Any) -> str:
    """The tag of this install's pre-restore safety dumps."""
    return owner_tag(_SAFETY_DUMP_SCOPE, await database_identity(db))


def newest_backup(listings: Sequence[ArchiveListing], tag: str | None) -> ArchiveListing | None:
    """The archive "latest" and the restore drill take.

    The newest one this destination made; where it has made none that are
    still there (a fresh upgrade, a destination set up to read another
    server's archives), the newest of the place. Safety dumps never (#1574).
    """
    backups = [a for a in listings if not is_pre_restore_archive(a.filename)]
    own = [a for a in backups if tag is not None and tag_of(a.filename) == tag]
    return max(own or backups, key=lambda a: a.created_at, default=None)
