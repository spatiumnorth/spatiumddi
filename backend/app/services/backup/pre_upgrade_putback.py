"""Put the pre-upgrade snapshot back (#5101, step 2).

An acknowledged schema rollback (#1227) boots the older slot, whose pods then
wait for a schema they can read while the newer release's api keeps serving
(#4678). The snapshot the migrate step took (:mod:`.pre_upgrade`) is the
database as that older release left it, so replaying it in one transaction,
with nothing migrating afterwards, hands the install back to the older release
whole: its waiting pods see their own head and start on it.

The replay is the restore's own (:func:`.restore.apply_backup_restore` with
``put_back=True``): the same lock and clear, the same replay in one
transaction, run under the restore's advisory lock, which is released only
after the commit. ``app.core.restore_gate`` makes the older pods wait on that
lock, so none of them starts on a half-written schema. ``put_back`` skips the
migrate-up and the key rewrap.

The snapshot is taken as the upgrade runs, so its appliance rows still ask for
that upgrade. The replay drops such requests (:mod:`.host_intents`, #6151), or
the older release's supervisor would run the upgrade again.

It is the one restore that is allowed in the mixed-release state, and it is
only allowed there. :func:`check_preconditions` refuses everything else with a
machine-readable code, so it cannot run on an install that was not rolled back
across the snapshot's migration.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import structlog
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.services.appliance import slot as slot_service
from app.services.backup import pre_upgrade
from app.services.backup.restore import CONFIRM_PHRASE, RestoreOutcome, apply_backup_restore

logger = structlog.get_logger(__name__)


class PutBackRefused(Exception):
    """A precondition does not hold. ``status`` is the HTTP status to answer with."""

    def __init__(self, code: str, message: str, *, status: int = 409, **extra: Any) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = status
        self.extra = extra

    def detail(self) -> dict[str, Any]:
        return {"code": self.code, "message": self.message, **self.extra}


@dataclass(frozen=True)
class PutBackPlan:
    path: Path
    filename: str
    created_at: str | None
    from_head: str
    to_head: str
    from_version: str | None
    to_version: str | None
    booted_version: str


def booted_slot_version() -> str | None:
    """The release the host booted, or None when this is not an appliance."""
    slots = slot_service.get_slot_status()
    if not slots.appliance_mode:
        return None
    if slots.current_slot == "slot_a":
        return slots.slot_a_version
    if slots.current_slot == "slot_b":
        return slots.slot_b_version
    return None


async def check_preconditions(
    db: AsyncSession, *, confirm_filename: str, directory: Path | None = None
) -> PutBackPlan:
    """Raise :class:`PutBackRefused` unless a put-back is safe right now.

    Safe means all of: a complete snapshot exists; the database is at that
    snapshot's ``to_head``; and the host has booted the release whose bundled
    head is the snapshot's ``from_head``, which is the state an acknowledged
    rollback leaves. Nothing here changes any state.
    """
    from app.services.upgrades import schema_rollback as sr  # noqa: PLC0415
    from app.services.upgrades.safety import assert_no_upgrade_in_flight  # noqa: PLC0415

    d = directory or pre_upgrade.SNAPSHOT_DIR
    snapshots = (await asyncio.to_thread(pre_upgrade.read_status, d))["snapshots"]
    if not snapshots:
        raise PutBackRefused(
            "no_pre_upgrade_snapshot",
            "There is no pre-upgrade snapshot on this install, so there is nothing to put back.",
        )
    snap = next((s for s in snapshots if s["filename"] == confirm_filename), None)
    if snap is None:
        raise PutBackRefused(
            "confirmation_mismatch",
            "confirm_filename must be the snapshot's filename, exactly.",
            status=422,
            snapshots=[s["filename"] for s in snapshots],
        )
    path = d / snap["filename"]
    try:
        await asyncio.to_thread(pre_upgrade._verify, path)
    except Exception as exc:  # noqa: BLE001 — any unreadable archive is "incomplete"
        raise PutBackRefused(
            "pre_upgrade_snapshot_incomplete",
            f"The snapshot {snap['filename']} is not a complete archive ({exc}).",
        ) from exc
    from_head, to_head = snap.get("from_head"), snap.get("to_head")
    if not from_head or not to_head:
        raise PutBackRefused(
            "pre_upgrade_snapshot_incomplete",
            f"The snapshot {snap['filename']} does not record the schema heads it spans.",
        )

    revision = await sr._database_revision(db)
    if revision != to_head:
        raise PutBackRefused(
            "database_not_at_snapshot_head",
            f"The database is at schema {revision}, not {to_head}, the head the snapshot was "
            "taken for. The snapshot goes back only over the migration it was taken before.",
            database_revision=revision,
            snapshot_to_head=to_head,
        )

    booted = booted_slot_version()
    if not booted:
        raise PutBackRefused(
            "booted_release_unknown",
            "The release the host has booted is not known (not an appliance, or the slot "
            "reports no version), so it cannot be checked against the snapshot.",
        )
    if not sr.mixed_release_state(booted, settings.version):
        raise PutBackRefused(
            "not_rolled_back",
            f"The host is booted into {booted}, the release this console serves. A put-back "
            "is only for the state after a schema rollback, once the older slot has booted.",
            booted_slot_version=booted,
            serving_version=settings.version,
        )
    # Bundled first (generated from the release tags); a release the bundle
    # does not list yet, such as one cut after this build, is answered by the
    # row that release recorded itself, which a release only writes against
    # its own head (see schema_rollback's module docstring).
    booted_head, _source = await sr._target_head(db, booted)
    if booted_head is None:
        raise PutBackRefused(
            "booted_release_unknown",
            f"The schema head {booted} was built with is not known, so it cannot be checked "
            "against the snapshot.",
            booted_slot_version=booted,
        )
    if booted_head != from_head:
        raise PutBackRefused(
            "booted_release_mismatch",
            f"The host is booted into {booted}, built with schema {booted_head}; the snapshot "
            f"holds schema {from_head}, which that release cannot run on.",
            booted_slot_version=booted,
            booted_head=booted_head,
            snapshot_from_head=from_head,
        )
    await assert_no_upgrade_in_flight(db, operation_hint="pre-upgrade put-back")
    return PutBackPlan(
        path=path,
        filename=snap["filename"],
        created_at=snap.get("created_at"),
        from_head=from_head,
        to_head=to_head,
        from_version=snap.get("from_version"),
        to_version=snap.get("to_version"),
        booted_version=booted,
    )


async def put_back(
    db: AsyncSession, plan: PutBackPlan, *, restorer_ip: str | None = None
) -> RestoreOutcome:
    """Replay the snapshot's database dump. Raises the restore's own errors."""
    archive_bytes = await asyncio.to_thread(plan.path.read_bytes)
    logger.warning(
        "pre_upgrade_put_back_started",
        snapshot=plan.filename,
        snapshot_created_at=plan.created_at,
        from_head=plan.from_head,
        to_head=plan.to_head,
        booted_slot_version=plan.booted_version,
    )
    return await apply_backup_restore(
        db,
        archive_bytes=archive_bytes,
        passphrase=pre_upgrade.PASSPHRASE,
        confirmation_phrase=CONFIRM_PHRASE,
        db_url=str(settings.database_url),
        put_back=True,
        restorer_ip=restorer_ip,
    )
