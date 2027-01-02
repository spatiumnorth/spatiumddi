"""Bring every DNS server to the restored records (#7319).

An agent writes its zones again only when the structural tag of its bundle moves.
In a group without views neither the records nor the serial are part of that tag:
a change reaches the server as a queued op. A restore replaces the rows and queues
nothing, so an agent was told that nothing had changed, and its server went on
serving the records from before the restore.

So the replay settles the DNS servers itself, in its own transaction: nothing reads
the restored rows before they are settled, and a restore that is cut short leaves
nothing half done. It reads the live rows before it clears them (:func:`capture`),
and :func:`replay_postlude`:

* makes every agent write all its zones once. ``dns_server.zone_resync_seq`` is part
  of the tag, but one more than the archive's copy of it can be the number the agent
  holds already. It takes the time instead (:func:`.server_resync.resync_stamp`). A
  bundle stored in the archive is not served again;
* moves each zone's serial past the highest one it was served at, so that a secondary
  follows the restored zone instead of keeping its newer copy. Where nobody here can
  know that one, it goes far past the one it knows: for a zone deleted since the
  backup, one whose clients write to it, and every zone of a restore on another install;
* drops the changes still queued for those servers. The full write has every restored
  record, and a queued op would put an older one on top of it. A PowerDNS server is
  also told which names to take out of a zone that its clients write to: the full write
  keeps every name there that the bundle does not have, as one may be a client's;
* forgets the serials the servers reported, and notes for each agent server and zone
  the one it is awaited at (``DNSServerZoneState``). Until a server reports it, the
  console does not call the zone in sync, and nothing it still serves from before is
  read back into the database.

A server that is away at the time finds all of it at its next poll.

A server without an agent (a hosted provider, Windows DNS, Technitium's own API) is sent
nothing. There is no write of a whole zone for it, and a restore must not delete at a
provider what nobody asked it to delete there. A change that waited for it in the archive
is dropped too, unless it still waits here: it may have been sent since, and the zone it
deletes may have been made again. The zones keep the serial they have, as nothing would
ever report a new one, and the restore's answer names the servers and says what to do.

The rows are the archive's, in the archive's schema. :func:`after_upgrade` settles what
an older one had no column for.
"""

from __future__ import annotations

import re
from collections.abc import Collection

import structlog
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine
from sqlalchemy.pool import NullPool

from app.db import task_connect_args
from app.drivers.dns import AGENTLESS_DRIVERS
from app.services.dns.agentless_held import ZONE_DELETE
from app.services.dns.ingest import OP_ATTRIBUTION_SLACK
from app.services.dns.pool_geo import EXTERNAL_IMPORT_SOURCE
from app.services.dns.record_ops import QUEUED_OP_STATES
from app.services.dns.rrset import RRSET_OPS
from app.services.dns.serial import SERIAL_MODULUS
from app.services.dns.server_resync import INGEST_DRIVERS, RESYNC_EPOCH

logger = structlog.get_logger(__name__)

# A restore that reloads none of these leaves what every server serves as it is.
_SERVED_TABLES = frozenset({"dns_server", "dns_zone", "dns_record"})

_MARKER = "spatium-restored-dns"
_REPORT_RE = re.compile(_MARKER + r"-(failed): (.*)")


def _sql_list(values: Collection[str]) -> str:
    return "(" + ", ".join(f"'{v}'" for v in sorted(values)) + ")"


_HAS_AGENT = f"driver NOT IN {_sql_list(AGENTLESS_DRIVERS)}"

_QUEUED = f"state IN {_sql_list(QUEUED_OP_STATES)}"

# An older archive's zones take no client updates, and have no column that says so.
_TAKES_UPDATES = (
    "EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = to_regclass('public.dns_zone')"
    " AND attname = 'dynamic_update_enabled' AND NOT attisdropped)"
)

# Which machine a server is: the identity that its agent registered with. The column can also
# note that the agent was stopped, and that a Fleet save gives the row to another engine.
_MACHINE = (
    "NULLIF(regexp_replace(to_jsonb(s) ->> 'agent_fingerprint',"
    " '^engine-switch:[^:]*:[^:]*:|[+]gone$', '', 'g'), '')"
)

_TODAY = "to_char(now() AT TIME ZONE 'UTC', 'YYYYMMDD')::bigint * 100"

# How far past ours a reported serial is believed, or past today's number, as when an
# agent reports one (``agents._SERIAL_ADOPT_HEADROOM``).
_BELIEVED_AHEAD = 1_000_000

# How far to go past the serial we know when the zone can have been served at a later
# one: more changes than it has had since.
_MISSED_CHANGES = 100_000


def _ahead(serial: str, of: str) -> str:
    """How far ``serial`` is past ``of``: later when it is above 0 and below 2^31
    (RFC 1982)."""
    return f"((({serial}) - ({of})) % {SERIAL_MODULUS} + {SERIAL_MODULUS}) % {SERIAL_MODULUS}"


# A zone's serial here is the latest one it is known to be served at: ours, or what a
# server last reported past it (a signed zone, a client's own updates). ``restored_at`` is
# when a backup was restored here last; a refused password has the same action. The records
# of clients are noted with ours, and both with what an operator moved to the trash. A zone
# counts whether it takes client updates now or not, as the restored one may.
_CAPTURE = f"""
DO $spatium$
BEGIN
    IF to_regclass('public.dns_server') IS NULL OR to_regclass('public.dns_zone') IS NULL THEN
        RETURN;  -- a new database: nothing was served from it
    END IF;
    CREATE TEMPORARY TABLE spatium_live_dns_server ON COMMIT DROP AS
        SELECT s.id, {_MACHINE} AS machine,
               (to_jsonb(s) ->> 'zone_resync_seq')::bigint AS zone_resync_seq,
               (to_jsonb(s) ->> 'bundle_dirty_seq')::bigint AS bundle_dirty_seq
          FROM public.dns_server s;
    CREATE TEMPORARY TABLE spatium_live_dns_zone ON COMMIT DROP AS
        SELECT z.id, z.group_id, z.view_id, lower(rtrim(z.name, '.')) AS name,
               z.dynamic_update_enabled AS by_clients,
               z.deleted_at IS NULL AS is_served,
               (SELECT max("timestamp") FROM public.audit_log
                 WHERE action = 'backup_restored' AND result = 'success') AS restored_at,
               z.group_id IN (SELECT group_id FROM public.dns_server
                               WHERE {_HAS_AGENT}) AS by_agent,
               (z.last_serial + coalesce(max(r.ahead) FILTER (
                   WHERE r.ahead < {2**31}
                     AND (r.ahead <= {_BELIEVED_AHEAD}
                          OR r.current_serial <= {_TODAY} + {_BELIEVED_AHEAD})
               ), 0)) % {SERIAL_MODULUS} AS serial
          FROM public.dns_zone z
          LEFT JOIN LATERAL (
              SELECT st.current_serial, {_ahead("st.current_serial", "z.last_serial")} AS ahead
                FROM public.dns_server_zone_state st
               WHERE st.zone_id = z.id AND st.current_serial >= 0
          ) r ON true
         GROUP BY z.id;
    CREATE TEMPORARY TABLE spatium_live_dns_report ON COMMIT DROP AS
        SELECT * FROM public.dns_ingest_snapshot;
    CREATE TEMPORARY TABLE spatium_live_dns_record ON COMMIT DROP AS
        SELECT NULL::uuid AS server_id, z.group_id, lower(rtrim(z.name, '.')) AS zone,
               z.dynamic_update_enabled AS took_updates, r.zone_id, r.id, r.view_id,
               r.name, lower(r.name) AS label, r.fqdn, r.record_type, r.value, r.ttl,
               r.priority, r.weight, r.port, r.created_at, r.modified_at,
               r.deleted_at IS NULL AS is_served,
               r.deleted_at IS NULL
                   AND r.import_source IS NOT DISTINCT FROM '{EXTERNAL_IMPORT_SOURCE}' AS by_client,
               r.deleted_at IS NOT NULL AS in_trash, false AS one_value, false AS is_beside
          FROM public.dns_zone z JOIN public.dns_record r ON r.zone_id = z.id
         WHERE z.deleted_at IS NULL
           AND z.group_id IN (SELECT group_id FROM public.dns_server
                               WHERE driver IN {_sql_list(INGEST_DRIVERS)});
    -- A server that was away has a name that was deleted meanwhile, until it is told.
    INSERT INTO pg_temp.spatium_live_dns_record
           (server_id, group_id, zone, took_updates, name, label, record_type, value, is_served,
            by_client, one_value)
        SELECT s.id, s.group_id, lower(rtrim(o.zone_name, '.')), z.dynamic_update_enabled,
               o.record ->> 'name', lower(o.record ->> 'name'), o.record ->> 'type',
               o.record ->> 'value', true, false,
               o.record ->> 'rrset_action' IS NOT DISTINCT FROM 'delete_value'
          FROM public.dns_record_op o JOIN public.dns_server s ON s.id = o.server_id
          LEFT JOIN public.dns_zone z ON z.id = o.zone_id
         WHERE s.driver IN {_sql_list(INGEST_DRIVERS)} AND o.{_QUEUED} AND o.op = 'delete';
    CREATE TEMPORARY TABLE spatium_live_dns_op ON COMMIT DROP AS
        SELECT o.id FROM public.dns_record_op o JOIN public.dns_server s ON s.id = o.server_id
         WHERE o.{_QUEUED} AND NOT (s.{_HAS_AGENT});
EXCEPTION WHEN OTHERS THEN
    RAISE WARNING '{_MARKER}-failed: %', SQLERRM;
END
$spatium$;
"""

# PostgreSQL has not looked at the tables that the replay has just loaded, nor at what was
# noted before. It guessed, and compared each noted name with every record: 50 s for 2,000
# zones, with every table locked. When this fails, the steps after it are slow, not wrong.
_LOOK_AT_THE_TABLES = """
DO $spatium$
DECLARE
    loaded regclass;
BEGIN
    FOR loaded IN
        SELECT c.oid FROM pg_class c
         WHERE c.relkind = 'r'
           AND (c.relnamespace = pg_my_temp_schema()
                OR c.relnamespace = 'public'::regnamespace
                   AND c.relname IN ('dns_server', 'dns_zone', 'dns_record', 'dns_record_op'))
    LOOP
        EXECUTE format('ANALYZE %s', loaded);
    END LOOP;
EXCEPTION WHEN OTHERS THEN
    RAISE WARNING 'no statistics for the DNS servers of the restore: %', SQLERRM;
END
$spatium$;
"""

# What each column of an agent server's row becomes: ``s`` is the restored row, ``l``
# the live one. An older archive's table does not have them all.
_SERVER_COLUMNS = {
    "zone_resync_seq": (
        "GREATEST(s.zone_resync_seq, l.zone_resync_seq, extract(epoch FROM "
        f"now() - timestamptz '{RESYNC_EPOCH.isoformat()}')::bigint) + 1"
    ),
    "zone_resync_pending_since": "NULL",
    # Past both, so that neither a bundle stored in the archive nor one still being
    # rendered from the live rows is taken for the restored one.
    "bundle_dirty_seq": "GREATEST(s.bundle_dirty_seq, l.bundle_dirty_seq) + 1",
    "bundle_dirty_at": "now()",
    "bundle_watermark": "NULL",
    # Nothing has been sent from the restored rows yet.
    "last_config_etag": "NULL",
}

_SETTLE_SERVERS = """
DO $spatium$
DECLARE
    assignments text;
BEGIN
    CREATE TEMPORARY TABLE IF NOT EXISTS spatium_live_dns_server (
        id uuid, zone_resync_seq bigint, bundle_dirty_seq bigint
    ) ON COMMIT DROP;
    SELECT string_agg(format('%I = %s', c.column_name, v.expression), ', ') INTO assignments
      FROM information_schema.columns c
      JOIN (VALUES {columns}) AS v (col, expression) ON v.col = c.column_name
     WHERE c.table_schema = 'public' AND c.table_name = 'dns_server';
    IF assignments IS NOT NULL THEN
        EXECUTE 'UPDATE public.dns_server AS t SET ' || assignments
             || ' FROM public.dns_server s'
             || ' LEFT JOIN pg_temp.spatium_live_dns_server l ON l.id = s.id'
             || $q$ WHERE s.id = t.id AND s.{has_agent}$q$;
    END IF;
EXCEPTION WHEN OTHERS THEN
    RAISE WARNING '{marker}-failed: %', SQLERRM;
END
$spatium$;
"""

# The number after the later of the archive's and the live one, as
# ``serial.compute_next_serial`` counts. A zone is looked up by its name as well: one
# deleted and made again since the backup has another id, and is served under this name.
# A group whose first agent server was added since the backup has none in the archive,
# but that server serves its zones, and registers again.
_SETTLE_SERIALS = """
DO $spatium$
BEGIN
    IF to_regclass('public.dns_zone') IS NULL THEN
        RETURN;
    END IF;
    CREATE TEMPORARY TABLE IF NOT EXISTS spatium_live_dns_zone (
        id uuid, group_id uuid, name text, by_clients boolean, by_agent boolean, serial bigint
    ) ON COMMIT DROP;
    CREATE TEMPORARY TABLE spatium_dns_serial ON COMMIT DROP AS
        WITH restored AS (
            SELECT id, group_id, lower(rtrim(name, '.')) AS name, last_serial::bigint AS serial
              FROM public.dns_zone
             WHERE zone_type = 'primary'
               AND group_id IN (SELECT group_id FROM public.dns_server WHERE {has_agent}
                                UNION
                                SELECT group_id FROM pg_temp.spatium_live_dns_zone
                                 WHERE by_agent)
        ), served AS (
            SELECT r.id, l.by_clients, {ahead} AS ahead
              FROM restored r JOIN pg_temp.spatium_live_dns_zone l ON l.id = r.id
            UNION ALL
            SELECT r.id, l.by_clients, {ahead}
              FROM restored r JOIN pg_temp.spatium_live_dns_zone l USING (group_id, name)
        ), known AS (
            SELECT r.id, count(s.id) > 0 AND NOT bool_or(s.by_clients) AS is_known,
                   (r.serial + coalesce(max(s.ahead) FILTER (WHERE s.ahead < 2147483648), 0))
                   % {modulus} AS serial
              FROM restored r LEFT JOIN served s ON s.id = r.id
             GROUP BY r.id, r.serial
        )
        SELECT id, (GREATEST({today}, serial + 1)
                    + CASE WHEN is_known THEN 0 ELSE {missed} END) % {modulus} AS serial
          FROM known;
    IF EXISTS (SELECT 1 FROM pg_temp.spatium_dns_serial WHERE serial > 2147483647)
       AND EXISTS (
           SELECT 1 FROM information_schema.columns
            WHERE table_schema = 'public' AND table_name = 'dns_zone'
              AND column_name = 'last_serial' AND data_type = 'integer') THEN
        -- An archive from before the upgrade that does the same.
        ALTER TABLE public.dns_zone ALTER COLUMN last_serial TYPE bigint;
    END IF;
    -- Never 0, which stands for a zone without a number.
    UPDATE public.dns_zone z SET last_serial = GREATEST(n.serial, 1)
      FROM pg_temp.spatium_dns_serial n WHERE n.id = z.id;
EXCEPTION WHEN OTHERS THEN
    RAISE WARNING '{marker}-failed: %', SQLERRM;
END
$spatium$;
"""

# What the clients of a zone wrote is only a copy of what its servers have, as they last
# reported it. When a server that had reported to the backup has reported again since, its
# later copy counts: a name that is only in the archive was taken away by its client. That
# is so for the same machine only, and as long as nobody put an older state in between, as
# the server reports what it was sent. Another machine, a zone that was made again and one in
# the trash do not say why they lack a name. There the archive's records stand, but for the
# names that a client has written since: such a name counts with all its values. When the
# archive has several for it, they can be other clients', and stand as well. A record that an
# operator deleted is in the trash, or one of ours took its place, which can be in the trash
# itself by now. One that was renamed still has its id. That is undone, like any other change.
_SETTLE_CLIENTS = """
DO $spatium$
BEGIN
    IF to_regclass('public.dns_record') IS NULL
       OR to_regclass('pg_temp.spatium_live_dns_record') IS NULL OR NOT {takes_updates} THEN
        RETURN;
    END IF;
    CREATE TEMPORARY TABLE spatium_archived_dns_report (
        zone_id uuid, machine text, reported_at timestamptz
    ) ON COMMIT DROP;
    IF to_regclass('public.dns_ingest_snapshot') IS NOT NULL THEN
        INSERT INTO pg_temp.spatium_archived_dns_report
            SELECT p.zone_id, {machine}, p.reported_at
              FROM public.dns_ingest_snapshot p JOIN public.dns_server s ON s.id = p.server_id;
    END IF;
    ANALYZE pg_temp.spatium_archived_dns_report;
    -- A zone that was made again since has another id, one that was moved another group. The
    -- time of a record is the database's, that of a report the api's. ``views`` are those of an
    -- operator that have a copy of the zone (``pool_geo.views_rendering_zone``).
    CREATE TEMPORARY TABLE spatium_dns_live_copy ON COMMIT DROP AS
        WITH restored AS (
            SELECT z.id, z.group_id, z.view_id, lower(rtrim(z.name, '.')) AS name,
                   z.last_serial AS serial,
                   (SELECT array_agg(v.id) FROM public.dns_view v
                     WHERE v.group_id = z.group_id
                       AND coalesce(v.id = z.view_id, v.id = ANY (o.views), true)) AS views,
                   coalesce(a.heard_at, s.heard_at, '-infinity') AS heard_at
              FROM public.dns_zone z
              LEFT JOIN (SELECT zone_id, array_agg(DISTINCT view_id) AS views
                           FROM public.dns_record
                          WHERE view_id IS NOT NULL AND deleted_at IS NULL
                            AND import_source IS DISTINCT FROM '{external}'
                          GROUP BY zone_id) o ON o.zone_id = z.id
              LEFT JOIN (SELECT zone_id, max(reported_at) AS heard_at
                           FROM pg_temp.spatium_archived_dns_report GROUP BY zone_id) a
                ON a.zone_id = z.id
              LEFT JOIN (SELECT group_id,
                                max((to_jsonb(v) ->> 'last_seen_at')::timestamptz) AS heard_at
                           FROM public.dns_server v GROUP BY group_id) s
                ON s.group_id = z.group_id
             WHERE z.dynamic_update_enabled AND z.deleted_at IS NULL
        ), known AS (
            SELECT r.id, r.views, r.heard_at, l.id AS live_id, false AS is_later
              FROM restored r JOIN pg_temp.spatium_live_dns_zone l
                ON l.group_id = r.group_id AND l.name = r.name
                   AND l.view_id IS NOT DISTINCT FROM r.view_id AND l.is_served
             WHERE l.id <> r.id
            UNION ALL
            SELECT r.id, r.views, r.heard_at, l.id, {ahead} < 2147483648
                   AND coalesce(l.restored_at <= r.heard_at, true)
              FROM restored r JOIN pg_temp.spatium_live_dns_zone l
                ON l.id = r.id AND l.is_served
        ), heard_again AS (
            SELECT DISTINCT l.zone_id
              FROM pg_temp.spatium_live_dns_report l
              JOIN pg_temp.spatium_live_dns_server s ON s.id = l.server_id
              JOIN pg_temp.spatium_archived_dns_report a
                ON a.zone_id = l.zone_id AND a.machine = s.machine
             WHERE l.reported_at > a.reported_at
        )
        SELECT DISTINCT ON (k.id) k.id, k.live_id, k.views, k.heard_at - {slack} AS since,
               k.live_id = k.id
                   AND (k.is_later AND h.zone_id IS NOT NULL OR NOT {reports_reloaded}) AS goes_on
          FROM known k LEFT JOIN heard_again h ON h.zone_id = k.live_id
         ORDER BY k.id, goes_on DESC, k.live_id = k.id;
    IF NOT EXISTS (SELECT 1 FROM pg_temp.spatium_dns_live_copy) THEN
        RETURN;
    END IF;
    -- PostgreSQL would read all zones for each record that a client has.
    CREATE INDEX ON pg_temp.spatium_dns_live_copy (live_id);
    ANALYZE pg_temp.spatium_dns_live_copy;
    -- A client's record from before the backup, and the archive does not have it: an older
    -- state was put in between.
    UPDATE pg_temp.spatium_dns_live_copy z SET goes_on = false
     WHERE {reports_reloaded} AND z.goes_on AND EXISTS (
         SELECT 1 FROM pg_temp.spatium_live_dns_record l
          WHERE l.zone_id = z.id AND l.by_client AND l.created_at <= z.since
            AND NOT EXISTS (SELECT 1 FROM public.dns_record r WHERE r.id = l.id));
    -- One that an operator renamed goes from its new name. The archive has it.
    UPDATE pg_temp.spatium_live_dns_record l SET by_client = false, one_value = true
      FROM public.dns_record r
     WHERE r.id = l.id AND l.by_client
       AND (lower(r.name), r.record_type) IS DISTINCT FROM (l.label, l.record_type);
    -- Which record can stand in the archive's zone is decided here, once. It has the view that
    -- it was read from, where its zone was in more than one (``dns.ingest``). When that view has
    -- no copy of the restored zone, it stands without one in a zone that is in one at most. In
    -- a zone that is in several others there is no place for it.
    UPDATE pg_temp.spatium_live_dns_record l
       SET view_id = NULL, by_client = coalesce(cardinality(z.views), 0) < 2,
           is_served = coalesce(cardinality(z.views), 0) < 2
      FROM pg_temp.spatium_dns_live_copy z
     WHERE z.live_id = l.zone_id AND l.by_client AND l.view_id IS NOT NULL
       AND (l.view_id = ANY (z.views)) IS NOT TRUE;
    -- The names that clients have in the archive: with the view, when it is only in that one, and
    -- whether it has more than one record that a server answers together.
    CREATE TEMPORARY TABLE spatium_archived_dns_name ON COMMIT DROP AS
        SELECT z.live_id, lower(r.name) AS label, r.record_type,
               CASE WHEN count(*) = count(r.view_id) AND count(DISTINCT r.view_id) = 1
                    THEN min(r.view_id::text)::uuid END AS view_id,
               count(*) > greatest(count(DISTINCT r.view_id), 1) AS is_shared
          FROM public.dns_record r JOIN pg_temp.spatium_dns_live_copy z ON z.id = r.zone_id
         WHERE r.import_source = '{external}' AND r.deleted_at IS NULL
         GROUP BY z.id, z.live_id, 2, 3;
    ANALYZE pg_temp.spatium_archived_dns_name;
    -- One without a view takes that view, or a name of one view would be answered in all. Unless
    -- the live zone has the name there too: this record is from another view then.
    UPDATE pg_temp.spatium_live_dns_record l SET view_id = r.view_id
      FROM pg_temp.spatium_archived_dns_name r
      JOIN pg_temp.spatium_dns_live_copy z ON z.live_id = r.live_id AND r.view_id = ANY (z.views)
     WHERE r.live_id = l.zone_id AND r.label = l.label AND r.record_type = l.record_type
       AND l.by_client AND l.view_id IS NULL
       AND NOT EXISTS (
           SELECT 1 FROM pg_temp.spatium_live_dns_record n
            WHERE n.zone_id = l.zone_id AND n.label = l.label AND n.record_type = l.record_type
              AND n.view_id = r.view_id AND n.is_served);
    -- Several clients can share a name, as domain controllers do. One that has registered since
    -- comes beside those in the archive: it does not say that the others are gone.
    UPDATE pg_temp.spatium_live_dns_record l SET is_beside = true
      FROM pg_temp.spatium_archived_dns_name r
     WHERE r.live_id = l.zone_id AND r.label = l.label AND r.record_type = l.record_type
       AND r.is_shared AND l.by_client;
    UPDATE pg_temp.spatium_live_dns_record l SET by_client = false, one_value = true
     WHERE l.by_client
       AND l.zone_id IN (SELECT live_id FROM pg_temp.spatium_dns_live_copy WHERE NOT goes_on)
       AND NOT EXISTS (
           SELECT 1 FROM pg_temp.spatium_dns_live_copy z
             JOIN pg_temp.spatium_live_dns_record n ON n.zone_id = z.live_id
            WHERE n.zone_id = l.zone_id AND n.label = l.label AND n.record_type = l.record_type
              AND n.by_client AND (z.goes_on OR n.created_at > z.since)
              AND (n.id = l.id OR NOT l.is_beside));
    -- A name of ours stays ours, and nothing can stand beside an alias.
    UPDATE pg_temp.spatium_live_dns_record l SET by_client = false, is_served = false
      FROM pg_temp.spatium_dns_live_copy z
     WHERE z.live_id = l.zone_id AND l.by_client AND EXISTS (
         SELECT 1 FROM public.dns_record r
          WHERE r.zone_id = z.id AND lower(r.name) = l.label AND r.deleted_at IS NULL
            AND r.import_source IS DISTINCT FROM '{external}'
            AND (r.record_type = l.record_type OR 'CNAME' IN (r.record_type, l.record_type)));
    -- An address refers to its record and has no index for that: PostgreSQL would read all
    -- addresses for each record deleted here.
    IF to_regclass('public.ip_address') IS NOT NULL THEN
        CREATE INDEX spatium_restored_dns ON public.ip_address (dns_record_id);
    END IF;
    -- A record goes when a later one takes its place, or when its client took it away. Then the
    -- live zone does not have it any more, and nothing shows an operator: it is not in the trash
    -- or under another name, and the name has none of ours and no newer one in the trash.
    DELETE FROM public.dns_record WHERE id IN (
        SELECT r.id
          FROM public.dns_record r
          JOIN pg_temp.spatium_dns_live_copy z ON z.id = r.zone_id
          LEFT JOIN pg_temp.spatium_live_dns_record o ON o.id = r.id
          LEFT JOIN pg_temp.spatium_live_dns_record l
            ON l.zone_id = z.live_id AND l.label = lower(r.name)
               AND (l.record_type = r.record_type
                    OR l.by_client AND 'CNAME' IN (l.record_type, r.record_type))
               AND NOT (l.in_trash
                        AND EXISTS (SELECT 1 FROM public.dns_record a WHERE a.id = l.id))
         WHERE r.import_source = '{external}' AND r.deleted_at IS NULL
           AND o.by_client IS NOT TRUE
         GROUP BY r.id, z.goes_on, o.id
        HAVING coalesce(bool_or(l.by_client AND coalesce(l.view_id = r.view_id, true)
                                AND NOT (l.is_beside AND l.record_type = r.record_type)), false)
            OR z.goes_on AND o.id IS NULL AND coalesce(bool_and(l.by_client), true));
    DROP INDEX IF EXISTS public.spatium_restored_dns;
    INSERT INTO public.dns_record
           (id, zone_id, view_id, name, fqdn, record_type, value, ttl, priority, weight, port,
            auto_generated, import_source, created_at, modified_at)
        SELECT l.id, z.id, l.view_id, l.name, l.fqdn, l.record_type, l.value, l.ttl,
               l.priority, l.weight, l.port, false, '{external}', l.created_at, l.modified_at
          FROM pg_temp.spatium_live_dns_record l
          JOIN pg_temp.spatium_dns_live_copy z ON z.live_id = l.zone_id
         WHERE l.by_client AND NOT EXISTS (  -- not twice in one view
             SELECT 1 FROM public.dns_record r
              WHERE r.zone_id = z.id AND lower(r.name) = l.label AND r.deleted_at IS NULL
                AND r.record_type = l.record_type AND r.value = l.value
                AND (r.priority, r.weight, r.port)
                    IS NOT DISTINCT FROM (l.priority, l.weight, l.port)
                AND coalesce(r.view_id = l.view_id, r.view_id IS NULL))
        ON CONFLICT (id) DO NOTHING;
    IF to_regclass('public.dns_ingest_snapshot') IS NOT NULL THEN
        DELETE FROM public.dns_ingest_snapshot p USING pg_temp.spatium_dns_live_copy z
         WHERE p.zone_id = z.id AND z.goes_on;
        INSERT INTO public.dns_ingest_snapshot (server_id, zone_id, record_keys, reported_at)
            SELECT l.server_id, z.id, l.record_keys, l.reported_at
              FROM pg_temp.spatium_live_dns_report l
              JOIN pg_temp.spatium_dns_live_copy z ON z.live_id = l.zone_id AND z.goes_on
              JOIN public.dns_server s ON s.id = l.server_id;
    END IF;
EXCEPTION WHEN OTHERS THEN
    RAISE WARNING '{marker}-failed: %', SQLERRM;
END
$spatium$;
"""

# Signing and unsigning stay: they say what the restored zone says. A key rollover is
# done once, and it was asked for before the backup. The new ops are queued by the
# replay, so they ship with the first bundle of the restored rows, after its full write.
# That write takes every name out of a zone that the bundle does not have. Only where clients
# write to the zone as well it keeps those that may be theirs: PowerDNS's agent all of them,
# BIND9's the ones that it does not know as ours. It knows them if the zone took client
# updates when it was last written, but not what a client has written since. A client's name
# goes value by value: it may be registered again before a server that is away hears of this.
_SETTLE_QUEUE = """
DO $spatium$
BEGIN
    IF to_regclass('public.dns_record_op') IS NULL THEN
        RETURN;
    END IF;
    CREATE TEMPORARY TABLE IF NOT EXISTS spatium_live_dns_op (id uuid) ON COMMIT DROP;
    DELETE FROM public.dns_record_op o USING public.dns_server s
     WHERE s.id = o.server_id AND o.{queued} AND o.op IN {dropped}
       AND (s.{has_agent}
            OR NOT EXISTS (SELECT 1 FROM pg_temp.spatium_live_dns_op l WHERE l.id = o.id));
    IF to_regclass('pg_temp.spatium_live_dns_record') IS NULL OR NOT {takes_updates} THEN
        RETURN;
    END IF;
    CREATE TEMPORARY TABLE spatium_dns_change ON COMMIT DROP AS
        SELECT DISTINCT ON (s.id, z.id, l.label, l.record_type, CASE WHEN l.one_value
                   THEN concat_ws(' ', l.priority, l.weight, l.port, l.value) END)
               gen_random_uuid() AS id, 'delete' AS op, now() AS created_at,
               s.id AS server_id, z.id AS zone_id, z.name AS zone_name, z.last_serial,
               jsonb_build_object('name', l.name, 'type', l.record_type, 'value', l.value,
                   'priority', l.priority, 'weight', l.weight, 'port', l.port)
                   || CASE WHEN l.one_value THEN '{"rrset_action": "delete_value"}'::jsonb
                      ELSE '{"rrset": {"members": []}}'::jsonb END AS record
          FROM pg_temp.spatium_live_dns_record l
          JOIN public.dns_zone z
            ON z.group_id = l.group_id AND lower(rtrim(z.name, '.')) = l.zone
               AND z.dynamic_update_enabled AND z.deleted_at IS NULL
          JOIN public.dns_server s
            ON s.group_id = z.group_id
               AND (s.driver = 'powerdns'
                    OR s.driver = 'bind9' AND (NOT l.took_updates OR l.one_value))
               AND (l.server_id IS NULL OR l.server_id = s.id)
         WHERE l.is_served AND NOT l.by_client
           AND NOT (l.label = '@' AND l.record_type = 'NS')
           AND NOT EXISTS (
             SELECT 1 FROM public.dns_record r
              WHERE r.zone_id = z.id AND lower(r.name) = l.label
                AND r.record_type = l.record_type AND r.deleted_at IS NULL);
    -- PowerDNS has no record beside an alias. An older agent's full write leaves out the
    -- restored one while the other is still there: it goes out again, after the removal.
    INSERT INTO pg_temp.spatium_dns_change
        SELECT gen_random_uuid(), 'create', n.created_at + interval '1 microsecond',
               n.server_id, n.zone_id, n.zone_name, n.last_serial,
               jsonb_build_object('name', min(r.name), 'type', r.record_type,
                   'value', min(r.value), 'rrset', jsonb_build_object(
                       'ttl', min(coalesce(r.ttl, z.ttl)),
                       'members', jsonb_agg(DISTINCT jsonb_strip_nulls(jsonb_build_object(
                           'value', r.value, 'priority', r.priority, 'weight', r.weight,
                           'port', r.port)))))
          FROM (SELECT DISTINCT created_at, server_id, zone_id, zone_name, last_serial,
                       lower(record ->> 'name') AS label, record ->> 'type' = 'CNAME' AS was_alias
                  FROM pg_temp.spatium_dns_change) n
          JOIN public.dns_zone z ON z.id = n.zone_id
          JOIN public.dns_record r ON r.zone_id = n.zone_id AND lower(r.name) = n.label
               AND (r.record_type = 'CNAME') <> n.was_alias AND r.deleted_at IS NULL
         GROUP BY n.created_at, n.server_id, n.zone_id, n.zone_name, n.last_serial, n.label,
                  r.record_type;
    INSERT INTO public.dns_record_op
           (id, server_id, zone_name, op, record, target_serial, state, attempts, created_at)
        SELECT id, server_id, zone_name, op, record, last_serial, 'pending', 0, created_at
          FROM pg_temp.spatium_dns_change;
    IF EXISTS (SELECT 1 FROM information_schema.columns
                WHERE table_schema = 'public' AND table_name = 'dns_record_op'
                  AND column_name = 'zone_id') THEN
        UPDATE public.dns_record_op o SET zone_id = n.zone_id
          FROM pg_temp.spatium_dns_change n WHERE n.id = o.id;
    END IF;
EXCEPTION WHEN OTHERS THEN
    RAISE WARNING '{marker}-failed: %', SQLERRM;
END
$spatium$;
"""


# An agentless server has a row only where its zone was read back: "not reported" until
# that happens again is the truth about it.
_SETTLE_REPORTS = """
DO $spatium$
BEGIN
    IF to_regclass('public.dns_server_zone_state') IS NULL THEN
        RETURN;
    END IF;
    DELETE FROM public.dns_server_zone_state;
    INSERT INTO public.dns_server_zone_state (id, server_id, zone_id, current_serial)
        SELECT gen_random_uuid(), s.id, z.id, -z.last_serial
          FROM public.dns_server s JOIN public.dns_zone z ON z.group_id = s.group_id
         WHERE s.{has_agent} AND z.zone_type = 'primary' AND z.last_serial > 0
           AND to_jsonb(z) ->> 'deleted_at' IS NULL;
EXCEPTION WHEN OTHERS THEN
    RAISE WARNING '{marker}-failed: %', SQLERRM;
END
$spatium$;
"""


# The scheduled sync copies both ways. Its last run in the archive is long past, so it
# would start in the minute after the restore, before anyone can look at a server.
_SETTLE_SYNC = """
DO $spatium$
BEGIN
    IF to_regclass('public.platform_settings') IS NOT NULL THEN
        UPDATE public.platform_settings SET dns_pull_from_server_last_run_at = now()
         WHERE dns_pull_from_server_enabled;
    END IF;
EXCEPTION WHEN OTHERS THEN
    RAISE WARNING '{marker}-failed: %', SQLERRM;
END
$spatium$;
"""

_WITHOUT_AGENT = f"""
SELECT s.name FROM public.dns_server s
 WHERE NOT (s.{_HAS_AGENT})
   AND EXISTS (SELECT 1 FROM public.dns_zone z
                WHERE z.group_id = s.group_id AND z.zone_type = 'primary'
                  AND z.deleted_at IS NULL)
 ORDER BY s.name
"""

_SCHEDULED_SYNC = """
SELECT dns_pull_from_server_interval_minutes FROM public.platform_settings
 WHERE dns_pull_from_server_enabled
"""


def _fill(block: str, tables: Collection[str] | None = None) -> str:
    # ``replace``, not ``format``: the blocks have their own ``%`` and quoting.
    for name, value in {
        "marker": _MARKER,
        "has_agent": _HAS_AGENT,
        "queued": _QUEUED,
        "takes_updates": _TAKES_UPDATES,
        "machine": _MACHINE,
        "columns": ", ".join(f"('{c}', $e${e}$e$)" for c, e in _SERVER_COLUMNS.items()),
        "ahead": _ahead("l.serial", "r.serial"),
        "today": _TODAY,
        "missed": str(_MISSED_CHANGES),
        "modulus": str(SERIAL_MODULUS),
        "dropped": _sql_list({*RRSET_OPS, "dnssec_rollover", ZONE_DELETE}),
        "external": EXTERNAL_IMPORT_SOURCE,
        "slack": f"interval '{OP_ATTRIBUTION_SLACK.total_seconds()} seconds'",
        "reports_reloaded": str(tables is None or "dns_ingest_snapshot" in tables).lower(),
    }.items():
        block = block.replace("{" + name + "}", value)
    return block


def _reloads_what_is_served(tables: Collection[str] | None) -> bool:
    return tables is None or not _SERVED_TABLES.isdisjoint(tables)


def capture(tables: Collection[str] | None = None) -> str:
    """SQL for after a replay has locked the tables and before it clears them.

    ``tables`` is what a selective restore reloads, None for a full one, here and in
    :func:`replay_postlude`."""
    return _CAPTURE if _reloads_what_is_served(tables) else ""


def replay_postlude(tables: Collection[str] | None = None) -> str:
    """SQL for the end of a replay's transaction."""
    if not _reloads_what_is_served(tables):
        return ""
    return _LOOK_AT_THE_TABLES + _fill(
        _SETTLE_SERVERS
        + _SETTLE_CLIENTS  # compares the archive's serials, which the next one replaces
        + _SETTLE_SERIALS
        + _SETTLE_QUEUE
        + _SETTLE_REPORTS
        + _SETTLE_SYNC,
        tables,
    )


async def after_upgrade(db_url: str, tables: Collection[str] | None = None) -> list[str]:
    """What is left once the schema is this build's. Returns what the restore's answer
    has to say about it.

    An older archive had no ``zone_resync_seq``. The column is there now, and 0 says that
    the replay did not set it."""
    if not _reloads_what_is_served(tables):
        return []
    unsettled = text(
        f"SELECT count(*) FROM public.dns_server WHERE {_HAS_AGENT} AND zone_resync_seq = 0"
    )
    warnings = []
    engine = create_async_engine(db_url, poolclass=NullPool, connect_args=task_connect_args())
    try:
        async with engine.begin() as conn:
            if await conn.scalar(unsettled):
                await conn.exec_driver_sql(_fill(_SETTLE_SERVERS))
                if await conn.scalar(unsettled):
                    warnings.append(_not_settled("a server still has no new number"))
        async with engine.connect() as conn:
            without_agent = [str(n) for n in await conn.scalars(text(_WITHOUT_AGENT))]
            if without_agent:
                every = await conn.scalar(text(_SCHEDULED_SYNC))
                warnings.append(_nothing_sent(without_agent, every))
    except Exception as exc:  # noqa: BLE001 — the data is in; say so
        warnings.append(_not_settled(str(exc)))
    finally:
        await engine.dispose()
    return warnings


def _nothing_sent(servers: list[str], sync_every: int | None) -> str:
    names = ", ".join(servers[:10]) + (f" and {len(servers) - 10} more" * (len(servers) > 10))
    said = (
        f"Nothing was sent to the DNS servers without an agent: {names}. They go on serving "
        "the records from before the restore. Compare each of their zones on its Drift tab, "
        'delete at the server what the zone should not have, and only then use "Sync with '
        'server". It only adds, on both sides: what was added since the backup and is still '
        "on the server comes back into SpatiumDDI."
    )
    if sync_every is not None:
        said += (
            f" The scheduled sync is on and does the same by itself, first in {sync_every} "
            "minutes. Turn it off until you are done (Settings, Zone ↔ Server Reconciliation)."
        )
    return said


def _not_settled(why: str) -> str:
    logger.error("backup_restore_dns_servers_not_settled", error=why)
    return (
        f"Could not have the DNS servers write the restored records ({why}). One may go on "
        "serving the records from before the restore: restart the DNS agent of each "
        "server, and compare a zone on its Drift tab."
    )


def restore_warnings(replay_stderr: str) -> list[str]:
    """What the restore answer says about :func:`replay_postlude`, read off the
    replay's stderr. Empty when all went well."""
    failed = [m.group(2).strip() for m in _REPORT_RE.finditer(replay_stderr)]
    return [_not_settled("; ".join(failed))] if failed else []
