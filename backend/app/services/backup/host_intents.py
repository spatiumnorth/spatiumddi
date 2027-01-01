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

Control-plane cluster membership (#6256) is a fact about the nodes, not
configuration, and the install being restored over knows it better than the
archive: a replayed ``leaving`` row made a healthy member leave the cluster and
wipe itself. So the replay reads the live appliance rows before it clears them
(:func:`capture`) and, still in its transaction:

* a row the live install has too (same id) keeps the live membership columns, a
  pending change included: that change was under way before the restore;
* a row only the archive has loses its pending promote / demote / eviction. It
  also loses its ``cluster_role`` when the live install has a formed cluster (a
  seed), which therefore does not include it. A node that is a member after all
  says so: its ``ready`` report settles the row again, if the cluster has a Node
  for it (#6269). With no live cluster to
  compare with (a fresh or lost database) the role is kept here, so the control
  plane is never sized down on a guess; :mod:`.cluster_nodes` then compares it
  with the Nodes of the cluster restored onto (#6269).

SSH keys (#6714) are in the settings and nowhere else once the installer's key
has been imported (#5486), and an empty list tells every appliance that key
management is off: the host then writes a note over ``authorized_keys``. So an
archive that holds no key leaves this install's own in place. One that holds
keys replaces them, like the rest of the settings: a key added after the backup
goes, and one removed since comes back. The restore's result names the keys in
each case, because whoever removed a stolen key has to hear that it is back.

An API token from an "Exclude secrets" archive (#6782) matches nothing any more
and is written down as revoked, so that nothing counts it as a working one.
"""

from __future__ import annotations

import json
import re
from collections.abc import Collection
from typing import Any

import structlog

from app.core.security import SCRUBBED_DIGEST_PREFIX
from app.services.appliance.ssh import key_fingerprint

logger = structlog.get_logger(__name__)

# ``appliance`` columns that ask the host to do something once. Each is put
# back to its default. Standing configuration (roles, mounts, interfaces) is not
# a request, and cluster membership has its own rules (below).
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

# Membership columns a row takes from the live install (#6256). ``state`` and
# ``revoked_at`` are here because the control-plane size counts approved rows
# only; the identity carry (:mod:`.appliance_identity`) also puts them back,
# but in a later transaction. ``node_ip`` / ``node_ips`` are what the peer
# firewalls are built from.
_LIVE_COLUMNS = (
    "state",
    "revoked_at",
    "cluster_role",
    "desired_cluster_role",
    "cluster_join_state",
    "cluster_join_reason",
    "cluster_join_state_at",
    "cluster_transition_id",
    "cluster_transition_at",
    "desired_k3s_server_url",
    "desired_k3s_join_token_encrypted",
    "k3s_join_token_encrypted",
    "evict_requested",
    "evict_after_demote",
    "node_ip",
    "node_ips",
)

# The membership columns the identity carry (:mod:`.appliance_identity`) puts
# back when the replayed table was too old to take them. It already handles the
# first two itself.
CARRIED_MEMBERSHIP_COLUMNS = tuple(c for c in _LIVE_COLUMNS if c not in ("state", "revoked_at"))

# What a row only the archive has is set to. HAS_PRIMARY is whether the live
# install has a formed cluster. A join state that reports a change under way
# goes; ``ready`` and ``failed`` stay as the record of what happened.
_KEPT_STATE = "NOT HAS_PRIMARY AND cluster_join_state IN ('ready', 'failed')"
_ARCHIVE_ONLY = {
    "cluster_role": "CASE WHEN NOT HAS_PRIMARY THEN cluster_role END",
    "cluster_join_state": f"CASE WHEN {_KEPT_STATE} THEN cluster_join_state END",
    "cluster_join_reason": f"CASE WHEN {_KEPT_STATE} THEN cluster_join_reason END",
    "cluster_join_state_at": f"CASE WHEN {_KEPT_STATE} THEN cluster_join_state_at END",
    "desired_cluster_role": "NULL",
    "cluster_transition_id": "NULL",
    "cluster_transition_at": "NULL",
    "desired_k3s_server_url": "NULL",
    "desired_k3s_join_token_encrypted": "NULL",
    "evict_requested": "DEFAULT",
    "evict_after_demote": "DEFAULT",
}

# The replay's DO blocks report on psql's stderr, as warnings: the dump's script
# raises ``client_min_messages`` above NOTICE.
_MARKER = "spatium-host-intent"
_REPORT_RE = re.compile(
    _MARKER + r"-(dropped|run|failed|change|member|removed|unproven|seed|membership|ssh): (.*)"
)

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

_CAPTURE_LIVE_MEMBERSHIP = f"""
DO $spatium$
BEGIN
    IF to_regclass('public.appliance') IS NOT NULL THEN
        CREATE TEMPORARY TABLE spatium_live_appliance ON COMMIT DROP AS
            SELECT to_jsonb(t) AS j FROM public.appliance t;
    END IF;
EXCEPTION WHEN OTHERS THEN
    RAISE WARNING '{_MARKER}-membership: %', SQLERRM;
END
$spatium$;
"""

_CAPTURE_LIVE_SSH_KEYS = """
DO $spatium$
BEGIN
    IF to_regclass('public.platform_settings') IS NOT NULL THEN
        CREATE TEMPORARY TABLE spatium_live_ssh_keys ON COMMIT DROP AS
            SELECT to_jsonb(t) -> 'ssh_authorized_keys' AS j
              FROM public.platform_settings t WHERE t.id = 1;
    END IF;
END
$spatium$;
"""


def capture(tables: Collection[str] | None = None) -> str:
    """SQL that reads what the live install keeps, for :func:`replay_postlude`.

    Runs after the replay has locked the tables and before it clears them.
    ``tables`` is what a selective restore reloads, None for a full one.
    """
    sql = ""
    if tables is None or "appliance" in tables:
        sql += _CAPTURE_LIVE_MEMBERSHIP
    if tables is None or "platform_settings" in tables:
        sql += _CAPTURE_LIVE_SSH_KEYS
    return sql


# As for the requests, the columns are those the restored table has.
_SETTLE_MEMBERSHIP = """
DO $spatium$
DECLARE
    has_primary boolean;
    from_live text;
    archive_only text;
    dropped text;
    changed text;
    removed text;
    unproven text;
    seed text;
BEGIN
    IF to_regclass('public.appliance') IS NULL THEN
        RETURN;
    END IF;
    IF to_regclass('pg_temp.spatium_live_appliance') IS NULL THEN
        CREATE TEMPORARY TABLE spatium_live_appliance (j jsonb) ON COMMIT DROP;
    END IF;
    SELECT EXISTS (
        SELECT 1 FROM pg_temp.spatium_live_appliance WHERE j ->> 'cluster_role' = 'primary'
    ) INTO has_primary;
    CREATE TEMPORARY TABLE spatium_cluster_rows ON COMMIT DROP AS
        SELECT a.j, l.j AS live,
               -- The identity carry replaces such a row with the live one.
               EXISTS (
                   SELECT 1 FROM pg_temp.spatium_live_appliance h
                    WHERE lower(h.j ->> 'hostname') = lower(a.j ->> 'hostname')
               ) AS name_is_live
          FROM (SELECT to_jsonb(t) AS j FROM public.appliance t) a
          LEFT JOIN pg_temp.spatium_live_appliance l ON l.j ->> 'id' = a.j ->> 'id';

    SELECT string_agg(p.label || ' on ' || p.hosts, '; ' ORDER BY p.label) INTO dropped
      FROM (
        SELECT k.label, string_agg(r.j ->> 'hostname', ', ' ORDER BY r.j ->> 'hostname') AS hosts
          FROM pg_temp.spatium_cluster_rows r
         CROSS JOIN LATERAL (VALUES
            ('promote', r.j ->> 'desired_cluster_role' = 'member',
             r.live ->> 'desired_cluster_role' = 'member'),
            ('demote', r.j ->> 'desired_cluster_role' = 'none',
             r.live ->> 'desired_cluster_role' = 'none'),
            ('node replacement or eviction', r.j ->> 'evict_requested' = 'true',
             r.live ->> 'evict_requested' = 'true')
         ) AS k (label, archived, under_way)
         WHERE k.archived AND k.under_way IS NOT TRUE
           AND coalesce(r.live, r.j) ->> 'revoked_at' IS NULL
         GROUP BY k.label
      ) AS p;
    SELECT string_agg(
               format('%s (archive: %s, kept: %s)', j ->> 'hostname',
                      coalesce(j ->> 'cluster_role', 'not a member'),
                      coalesce(live ->> 'cluster_role', 'not a member')),
               ', ' ORDER BY j ->> 'hostname') INTO changed
      FROM pg_temp.spatium_cluster_rows
     WHERE live IS NOT NULL AND live ->> 'revoked_at' IS NULL
       AND (j ->> 'cluster_role') IS DISTINCT FROM (live ->> 'cluster_role');
    SELECT string_agg(j ->> 'hostname', ', ' ORDER BY j ->> 'hostname')
               FILTER (WHERE has_primary),
           string_agg(j ->> 'hostname', ', ' ORDER BY j ->> 'hostname')
               FILTER (WHERE NOT has_primary AND j ->> 'cluster_role' = 'member'),
           string_agg(j ->> 'hostname', ', ' ORDER BY j ->> 'hostname')
               FILTER (WHERE NOT has_primary AND j ->> 'cluster_role' = 'primary')
      INTO removed, unproven, seed
      FROM pg_temp.spatium_cluster_rows
     WHERE live IS NULL AND NOT name_is_live
       AND j ->> 'cluster_role' IS NOT NULL AND j ->> 'revoked_at' IS NULL;

    SELECT string_agg(format('%1$I = (jsonb_populate_record(a, l.j)).%1$I', column_name), ', ')
      INTO from_live
      FROM information_schema.columns
     WHERE table_schema = 'public' AND table_name = 'appliance'
       AND column_name IN ({live_columns});
    IF from_live IS NOT NULL THEN
        EXECUTE 'UPDATE public.appliance AS a SET ' || from_live
             || ' FROM pg_temp.spatium_live_appliance l'
             || $q$ WHERE l.j ->> 'id' = to_jsonb(a) ->> 'id'$q$;
    END IF;
    SELECT string_agg(
               format('%I = %s', c.column_name,
                      replace(v.expression, 'HAS_PRIMARY', has_primary::text)), ', ')
      INTO archive_only
      FROM information_schema.columns c
      JOIN (VALUES {archive_only}) AS v (col, expression) ON v.col = c.column_name
     WHERE c.table_schema = 'public' AND c.table_name = 'appliance';
    IF archive_only IS NOT NULL THEN
        EXECUTE 'UPDATE public.appliance AS a SET ' || archive_only
             || ' WHERE NOT EXISTS (SELECT 1 FROM pg_temp.spatium_live_appliance l'
             || $q$ WHERE l.j ->> 'id' = to_jsonb(a) ->> 'id')$q$;
    END IF;

    -- Only now: a warning raised before a failed UPDATE would still go out.
    IF dropped IS NOT NULL THEN
        RAISE WARNING '{marker}-change: %', dropped;
    END IF;
    IF changed IS NOT NULL THEN
        RAISE WARNING '{marker}-member: %', changed;
    END IF;
    IF removed IS NOT NULL THEN
        RAISE WARNING '{marker}-removed: %', removed;
    END IF;
    IF unproven IS NOT NULL THEN
        RAISE WARNING '{marker}-unproven: %', unproven;
    END IF;
    IF seed IS NOT NULL THEN
        RAISE WARNING '{marker}-seed: %', seed;
    END IF;
EXCEPTION WHEN OTHERS THEN
    RAISE WARNING '{marker}-membership: %', SQLERRM;
END
$spatium$;
"""


def _settle_membership_sql() -> str:
    # ``replace``, not ``format``: the block has its own ``%`` and quoting.
    values = ", ".join(f"('{c}', $e${e}$e$)" for c, e in _ARCHIVE_ONLY.items())
    return (
        _SETTLE_MEMBERSHIP.replace("{marker}", _MARKER)
        .replace("{live_columns}", ", ".join(f"'{c}'" for c in _LIVE_COLUMNS))
        .replace("{archive_only}", values)
    )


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


# Reports both lists, for :func:`ssh_key_warnings` to compare. A table too old
# for the column fails the UPDATE; the variables outlive the failure.
_KEEP_SSH_KEYS = """
DO $spatium$
DECLARE
    live jsonb;
    archived jsonb;
    kept boolean := false;
BEGIN
    IF to_regclass('pg_temp.spatium_live_ssh_keys') IS NULL THEN
        RETURN;
    END IF;
    SELECT nullif(j, '[]') INTO live FROM pg_temp.spatium_live_ssh_keys;
    SELECT nullif(to_jsonb(t) -> 'ssh_authorized_keys', '[]') INTO archived
      FROM public.platform_settings t WHERE t.id = 1;
    IF live IS NOT NULL AND archived IS NULL THEN
        UPDATE public.platform_settings SET ssh_authorized_keys = live WHERE id = 1;
        kept := FOUND;
    END IF;
    RAISE WARNING '{marker}-ssh: %',
        jsonb_build_object('kept', kept, 'live', live, 'archive', archived);
EXCEPTION WHEN OTHERS THEN
    RAISE WARNING '{marker}-ssh: %',
        jsonb_build_object('kept', false, 'live', live, 'archive', archived);
END
$spatium$;
"""


# Done here and not in the archive, so that it holds for the archives made
# before this release too. A failure must not end the restore, and there is
# nothing to say about it: the list and the count look at the digest as well.
_REVOKE_CLEARED_TOKENS = f"""
DO $spatium$
BEGIN
    UPDATE public.api_token SET is_active = false
     WHERE is_active AND token_hash LIKE '{SCRUBBED_DIGEST_PREFIX}%';
EXCEPTION WHEN OTHERS THEN
    NULL;
END
$spatium$;
"""


def replay_postlude(tables: Collection[str] | None = None) -> str:
    """SQL for the end of a replay's transaction.

    ``tables`` is what a selective restore reloads, None for a full one. A
    table the replay does not touch keeps the live install's own rows.
    """
    sql = ""
    if tables is None or "appliance" in tables:
        sql += _DROP_APPLIANCE_REQUESTS.format(
            marker=_MARKER,
            columns=", ".join(f"'{c}'" for c in APPLIANCE_REQUEST_COLUMNS),
            labels=", ".join(f"('{c}', '{label}')" for c, label in _REQUEST_LABELS.items()),
        )
        sql += _settle_membership_sql()
    if tables is None or "system_upgrade_run" in tables:
        sql += _STOP_RUNNING_UPGRADES.format(marker=_MARKER, reason=_STOPPED_RUN)
    if tables is None or "platform_settings" in tables:
        sql += _KEEP_SSH_KEYS.format(marker=_MARKER)
    if tables is None or "api_token" in tables:
        sql += _REVOKE_CLEARED_TOKENS
    return sql


#: Added to the replay's report by :func:`.restore._replay_clean` when the
#: archive's script ended the transaction itself.
ENDED_TRANSACTION_MARKER = f"{_MARKER}-ended-transaction: yes"


# How the two warnings about roles nothing could vouch for start.
_UNCHECKED = "The archive lists "


def is_unchecked(warning: str) -> bool:
    """Whether :mod:`.cluster_nodes`, having compared the roles with the
    cluster's own nodes, has answered this one of :func:`restore_warnings`."""
    return warning.startswith(_UNCHECKED)


def _ssh_keys(entries: Any) -> dict[str, str]:
    """What to call each key of a stored list, by the key itself: a label or a
    note is not the key."""
    named: dict[str, str] = {}
    for entry in entries if isinstance(entries, list) else []:
        public_key = str(entry.get("public_key") or "") if isinstance(entry, dict) else ""
        parts = public_key.split(None, 2)
        if len(parts) < 2:
            continue
        name = entry.get("name") or "".join(parts[2:]) or key_fingerprint(public_key) or parts[0]
        note = entry.get("comment")
        named[parts[1]] = f"{name} ({note})" if note else str(name)
    return named


def _first_ten(names: list[str]) -> str:
    more = f" (and {len(names) - 10} more)" if len(names) > 10 else ""
    return ", ".join(names[:10]) + more


def ssh_key_warnings(report: dict[str, Any]) -> list[str]:
    """What the restore answer says about the SSH keys (#6714). Nothing when the
    archive holds the ones this install has."""
    live, archive = _ssh_keys(report["live"]), _ssh_keys(report["archive"])
    if live and not archive:
        names = _first_ten(list(live.values()))
        if report["kept"]:
            return [
                "The archive holds no SSH keys, so this install's own were kept. They sign in on "
                f"every appliance, as before the restore: {names}. Remove any that should not "
                "under Fleet, SSH."
            ]
        return [
            "The archive holds no SSH keys, and this install's own could not be kept: "
            f"{names}. No SSH key signs in on the appliances now. Sign in with the password, and "
            "add the keys again under Fleet, SSH."
        ]
    warnings: list[str] = []
    back = [name for key, name in archive.items() if key not in live]
    if back:
        warnings.append(
            "SSH keys that this install did not have came with the archive and sign in on every "
            f"appliance now: {_first_ten(back)}. If one was removed because it was lost or "
            "stolen, remove it again under Fleet, SSH."
        )
    gone = [name for key, name in live.items() if key not in archive]
    if gone:
        warnings.append(
            "SSH keys of this install that the archive does not hold no longer sign in: "
            f"{_first_ten(gone)}. Add any you still need under Fleet, SSH."
        )
    return warnings


def restore_warnings(replay_stderr: str) -> list[str]:
    """What the restore answer says about :func:`replay_postlude`, read off the
    replay's stderr. Empty when the archive held nothing pending."""
    found: dict[str, list[str]] = {}
    for match in _REPORT_RE.finditer(replay_stderr):
        found.setdefault(match.group(1), []).append(match.group(2).strip())
    warnings: list[str] = []
    if ENDED_TRANSACTION_MARKER in replay_stderr:
        warnings.append(
            "The archive's script ended the restore's transaction itself, which a "
            "SpatiumDDI backup never does. Treat what was restored as untrusted."
        )
    if found.get("dropped"):
        warnings.append(
            "Not restored, because the archive held them as still pending: "
            f"{'; '.join(found['dropped'])}. Schedule them again from Fleet if you still "
            "want them."
        )
        if any("OS upgrade on" in item for item in found["dropped"]):
            # The slot is armed on the node's own disk, which a restore cannot reach.
            warnings[-1] += (
                " A node that had already written the new slot still boots it at its next "
                "reboot: check the next boot slot before you reboot."
            )
    if found.get("run"):
        warnings.append(
            f"The rolling upgrade to {', '.join(found['run'])} that the archive held as "
            "running was marked aborted and will not resume. Check that no node is still "
            "cordoned, then plan it again if you still want it."
        )
    if found.get("failed"):
        logger.error("backup_restore_host_requests_not_dropped", errors=found["failed"])
        warnings.append(
            "Could not drop the requests the archive held as pending "
            f"({'; '.join(found['failed'])}), so the appliances may act on them. Check Fleet "
            "for a scheduled OS upgrade or reboot and for a running rolling upgrade, cancel "
            "what you do not want, and check the next boot slot before you reboot."
        )
    if found.get("change"):
        warnings.append(
            "Not restored, because a restore never starts a cluster change: the archive held "
            f"these as still pending: {'; '.join(found['change'])}. Check the control plane in "
            "Fleet, and do it again if you still want it."
        )
    if found.get("member"):
        warnings.append(
            "Control-plane membership is what this install had before the restore, not the "
            f"archive's: {', '.join(found['member'])}."
        )
    if found.get("removed"):
        warnings.append(
            "Not restored as control-plane members, because this install's cluster did not "
            f"have them: {', '.join(found['removed'])}. One that is still a member says so on "
            "its next heartbeat."
        )
    if found.get("unproven"):
        warnings.append(
            f"{_UNCHECKED}{', '.join(found['unproven'])} as control-plane members, and "
            "this install had no cluster to check that against. They count towards the "
            "control-plane size and quorum. Replace on a row in Fleet takes a node that no "
            "longer exists out of the count."
        )
    if found.get("seed"):
        warnings.append(
            f"{_UNCHECKED}{', '.join(found['seed'])} as the control-plane seed, and it "
            "is still recorded as that. If that appliance no longer exists, its row counts "
            "towards the control-plane size and Fleet cannot replace or revoke it."
        )
    if found.get("membership"):
        logger.error("backup_restore_cluster_membership_not_kept", errors=found["membership"])
        warnings.append(
            "Could not keep this install's control-plane membership "
            f"({'; '.join(found['membership'])}), so the appliances may act on what the "
            "archive held: a node can leave or join the cluster. Check the control plane in "
            "Fleet now, and clear any promote, demote or replacement you do not want."
        )
    if found.get("ssh"):
        # The last one is ours: the archive's own SQL ran before the postlude.
        warnings.extend(ssh_key_warnings(json.loads(found["ssh"][-1])))
    return warnings
