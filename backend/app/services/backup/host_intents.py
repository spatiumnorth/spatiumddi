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

import re
from collections.abc import Collection

import structlog

logger = structlog.get_logger(__name__)

# ``appliance`` columns that ask the host to do something once. Each is put
# back to its default. Standing configuration (roles, mounts, interfaces) and
# cluster membership (``desired_cluster_role``) are not requests of that kind.
APPLIANCE_REQUEST_COLUMNS = (
    # Schedule OS upgrade.
    "desired_appliance_version",
    "desired_slot_image_url",
    "desired_slot_image_sha256",
    "desired_slot_image_tls_insecure",
    # Boot once / set default / approve trial (``trial_approval`` is #6071's
    # column; a database without it is skipped, like any missing column).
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

# The column that says each request is pending, and what the operator is told
# was not restored. The other columns above are details of one of these.
_REQUEST_LABELS = {
    "desired_appliance_version": "OS upgrade",
    "desired_next_boot_slot": "Boot once",
    "desired_default_slot": "set default slot",
    "trial_approval": "trial boot approval",
    "reboot_requested": "reboot",
    "clear_upgrade_requested": "clear failed upgrade",
    "desired_restore_snapshot": "etcd snapshot restore",
}

# The replay's DO blocks report on psql's stderr, as warnings: the dump's script
# raises ``client_min_messages`` above NOTICE.
_MARKER = "spatium-host-intent"
_REPORT_RE = re.compile(_MARKER + r"-(dropped|run|failed): (.*)")

_STOPPED_RUN = (
    "Stopped by a database restore, which does not resume a rolling upgrade. Check "
    "that no node is still cordoned, then plan the upgrade again if you still want it."
)

# The column list is read from the database: an older archive does not have
# every column, and a put-back leaves the schema as old as the archive. A
# failure here must not undo a good restore, so it is caught and reported.
_DROP_APPLIANCE_REQUESTS = """
DO $spatium$
DECLARE
    assignments text;
    found text;
BEGIN
    SELECT string_agg(p.label || ' on ' || p.hosts, '; ' ORDER BY p.label) INTO found
      FROM (
        SELECT k.label, string_agg(a.j ->> 'hostname', ', ' ORDER BY a.j ->> 'hostname') AS hosts
          FROM (SELECT to_jsonb(t) AS j FROM public.appliance t) a
          JOIN (VALUES {labels}) AS k (col, label)
            ON coalesce(a.j ->> k.col, 'false') <> 'false'
         WHERE a.j ->> 'revoked_at' IS NULL
         GROUP BY k.label
      ) AS p;
    SELECT string_agg(format('%I = DEFAULT', column_name), ', ') INTO assignments
      FROM information_schema.columns
     WHERE table_schema = 'public' AND table_name = 'appliance'
       AND column_name IN ({columns});
    IF assignments IS NOT NULL THEN
        EXECUTE 'UPDATE public.appliance SET ' || assignments;
    END IF;
    -- Only now: a warning raised before a failed UPDATE would still go out.
    IF found IS NOT NULL THEN
        RAISE WARNING '{marker}-dropped: %', found;
    END IF;
EXCEPTION WHEN OTHERS THEN
    RAISE WARNING '{marker}-failed: %', SQLERRM;
END
$spatium$;
"""

_STOP_RUNNING_UPGRADES = """
DO $spatium$
DECLARE
    stopped text;
BEGIN
    IF to_regclass('public.system_upgrade_run') IS NOT NULL THEN
        WITH aborted AS (
            UPDATE public.system_upgrade_run
               SET state = 'aborted', lease_holder = NULL, finished_at = now(),
                   last_error = '{reason}'
             WHERE state = 'running'
         RETURNING target_version
        )
        SELECT string_agg(target_version, ', ') INTO stopped FROM aborted;
        IF stopped IS NOT NULL THEN
            RAISE WARNING '{marker}-run: %', stopped;
        END IF;
    END IF;
EXCEPTION WHEN OTHERS THEN
    RAISE WARNING '{marker}-failed: %', SQLERRM;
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
            marker=_MARKER,
            columns=", ".join(f"'{c}'" for c in APPLIANCE_REQUEST_COLUMNS),
            labels=", ".join(f"('{c}', '{label}')" for c, label in _REQUEST_LABELS.items()),
        )
    if tables is None or "system_upgrade_run" in tables:
        sql += _STOP_RUNNING_UPGRADES.format(marker=_MARKER, reason=_STOPPED_RUN)
    return sql


def restore_warnings(replay_stderr: str) -> list[str]:
    """What the restore answer says about :func:`replay_postlude`, read off the
    replay's stderr. Empty when the archive held nothing pending."""
    found: dict[str, list[str]] = {"dropped": [], "run": [], "failed": []}
    for match in _REPORT_RE.finditer(replay_stderr):
        found[match.group(1)].append(match.group(2).strip())
    warnings: list[str] = []
    if found["dropped"]:
        warnings.append(
            "Not restored, because the archive held them as still pending: "
            f"{'; '.join(found['dropped'])}. Schedule them again from Fleet if you still "
            "want them."
        )
    if found["run"]:
        warnings.append(
            f"The rolling upgrade to {', '.join(found['run'])} that the archive held as "
            "running was marked aborted and will not resume. Check that no node is still "
            "cordoned, then plan it again if you still want it."
        )
    if found["failed"]:
        logger.error("backup_restore_host_requests_not_dropped", errors=found["failed"])
        warnings.append(
            "Could not drop the requests the archive held as pending "
            f"({'; '.join(found['failed'])}), so the appliances may act on them. Check Fleet "
            "for a scheduled OS upgrade or reboot and for a running rolling upgrade, cancel "
            "what you do not want, and check the next boot slot before you reboot."
        )
    return warnings
