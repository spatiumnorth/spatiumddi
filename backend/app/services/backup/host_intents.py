"""Do not bring one-time host requests back with a restore (#6151).

The control plane asks an appliance to do something once by writing it on the
appliance row: apply this OS image, boot that slot, reboot. The request leaves
the row when the node has done it. An archive taken while one was pending
still holds it, so a restore used to ask for it again: after a rollback, the
pre-upgrade snapshot's put-back (#5101) brought the scheduled upgrade back,
the restored release's supervisor ran it, and the next reboot left the release
that had just been rolled back to. A rolling upgrade restored as ``running``
is the same request for a whole cluster: the worker's orphan sweep would drive
it again.

An archive records what was, not what to do now. So the replay itself drops
these, in its own transaction: no heartbeat or sweep ever reads one. The
operator schedules it again when they want it, which mints a fresh image URL
that the supervisor acts on.
"""

from __future__ import annotations

from collections.abc import Collection

# ``appliance`` columns that ask the host to do something once. Each is put
# back to its default. Standing configuration (roles, mounts, interfaces) and
# cluster membership (``desired_cluster_role``) are not requests of that kind.
APPLIANCE_REQUEST_COLUMNS = (
    # Schedule OS upgrade.
    "desired_appliance_version",
    "desired_slot_image_url",
    "desired_slot_image_sha256",
    "desired_slot_image_tls_insecure",
    # Boot once / set default / approve trial.
    "desired_next_boot_slot",
    "desired_default_slot",
    "trial_approval",
    # Reboot.
    "reboot_requested",
    "reboot_requested_at",
    "reboot_requested_boot_id",
    # Clear failed upgrade.
    "clear_upgrade_requested",
    "clear_upgrade_requested_at",
    # etcd snapshot restore.
    "desired_restore_snapshot",
)

DROPPED_WARNING = (
    "OS upgrades, slot switches and reboots that were pending when the archive was taken "
    "were not restored. Schedule them again from Fleet if you still want them."
)

_STOPPED_RUN = (
    "Stopped by a database restore, which does not resume a rolling upgrade. Check "
    "that no node is still cordoned, then plan the upgrade again if you still want it."
)

# The column list is read from the database: an older archive does not have
# every column, and a put-back leaves the schema as old as the archive.
_DROP_APPLIANCE_REQUESTS = """
DO $spatium$
DECLARE
    assignments text;
BEGIN
    SELECT string_agg(format('%I = DEFAULT', column_name), ', ') INTO assignments
      FROM information_schema.columns
     WHERE table_schema = 'public' AND table_name = 'appliance'
       AND column_name IN ({columns});
    IF assignments IS NOT NULL THEN
        EXECUTE 'UPDATE public.appliance SET ' || assignments;
    END IF;
END
$spatium$;
"""

_STOP_RUNNING_UPGRADES = """
DO $spatium$
BEGIN
    IF to_regclass('public.system_upgrade_run') IS NOT NULL THEN
        UPDATE public.system_upgrade_run
           SET state = 'aborted', lease_holder = NULL, finished_at = now(),
               last_error = '{reason}'
         WHERE state = 'running';
    END IF;
END
$spatium$;
"""


def replay_postlude(tables: Collection[str] | None = None) -> str:
    """SQL for the end of a replay's transaction.

    ``tables`` is what a selective restore reloads, None for a full one. A
    table the replay does not touch keeps the live install's own requests.
    """
    sql = ""
    if tables is None or "appliance" in tables:
        sql += _DROP_APPLIANCE_REQUESTS.format(
            columns=", ".join(f"'{c}'" for c in APPLIANCE_REQUEST_COLUMNS)
        )
    if tables is None or "system_upgrade_run" in tables:
        sql += _STOP_RUNNING_UPGRADES.format(reason=_STOPPED_RUN)
    return sql
