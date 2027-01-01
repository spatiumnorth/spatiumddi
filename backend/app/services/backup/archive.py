"""Build + read SpatiumDDI backup archives (issue #117 Phase 1a).

Layout (matches the spec in the issue body):

.. code-block:: text

    spatiumddi-backup-{hostname}-{YYYYMMDD-HHMMSS}-{random}[-own-{tag}].zip
    ├── manifest.json     # version, schema head, hostname, created_at
    ├── database.sql      # pg_dump --format=plain
    ├── secrets.enc       # passphrase-wrapped SECRET_KEY + metadata
    └── README.txt        # human-readable restore note

Phase 1a deliberately does **not** re-encrypt every Fernet-encrypted
column at backup time. Encrypted-at-rest fields stay encrypted with
the source install's ``SECRET_KEY`` inside the dump; the key itself
ships separately inside ``secrets.enc``, wrapped with the operator's
passphrase. On a cross-install restore, the restore decrypts each
secret with that key and re-encrypts it under the destination's own
keys (``rewrap.py``), so the operator copies no key by hand.

The whole flow is sync-friendly — ``pg_dump`` is the bottleneck and
it's invoked via a subprocess with the right ``PGPASSWORD`` env. We
use a temp directory rather than an in-memory ``BytesIO`` so very
large installs don't OOM the api container.
"""

from __future__ import annotations

import asyncio
import io
import json
import lzma
import os
import re
import secrets
import socket
import tempfile
import zipfile
import zlib
from collections.abc import Iterable, Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import structlog
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.core.security import SCRUBBED_DIGEST_PREFIX
from app.services.backup import ownership
from app.services.backup.crypto import encrypt_secrets, hint_reveals_passphrase
from app.services.backup.sections import (
    SECTIONS,
    SECTIONS_BY_KEY,
    left_out_section_keys,
    pointers_into_left_out,
    tables_for_sections,
)

logger = structlog.get_logger(__name__)

# Hard ceilings — a runaway dump on a misconfigured install
# shouldn't lock up the api forever. 30 minutes covers any
# realistic SpatiumDDI install (single-digit GB at the absolute
# top end); operators with bigger fleets need to revisit this.
_PG_DUMP_TIMEOUT_SECONDS = 30 * 60

# Ceiling on a backup archive as downloaded from a destination, in
# compressed bytes — the same 2 GB the upload endpoints enforce
# (``app.api.v1.backup.router._MAX_UPLOAD_BYTES``). Destination
# downloads used to have no cap at all (#1568).
MAX_ARCHIVE_BYTES = 2 * 1024 * 1024 * 1024

# Ceiling on the database member's DECLARED uncompressed size
# (``ZipInfo.file_size``) that ``extract_archive_members`` will read
# into memory (#1568). Same 20 GiB the restore drill allows a scratch
# database (``SPATIUM_DRILL_MAX_DB_BYTES`` default): far above any
# realistic dump, far below "crafted zip header OOMs the api".
_MAX_DUMP_MEMBER_BYTES = 20 * 1024**3


class BackupArchiveError(Exception):
    """Raised when archive building or reading fails for a reason
    that has nothing to do with crypto (pg_dump exit non-zero, zip
    is malformed, manifest missing, etc.).
    """


# ── URL parsing ────────────────────────────────────────────────────────


def _pg_env_from_url(url: str) -> tuple[dict[str, str], str]:
    """Translate a ``postgresql+asyncpg://user:pw@host:port/db`` URL
    into the env vars + dbname ``pg_dump`` / ``psql`` expect.
    """
    # Strip any ``+driver`` so urlparse parses the netloc cleanly.
    sanitised = url.replace("+asyncpg", "").replace("+psycopg2", "")
    parsed = urlparse(sanitised)
    if not parsed.hostname:
        raise BackupArchiveError("could not parse host from the database URL")
    if not parsed.path or parsed.path == "/":
        raise BackupArchiveError("could not parse dbname from the database URL")
    dbname = parsed.path.lstrip("/")
    env: dict[str, str] = {
        "PGHOST": parsed.hostname,
        "PGPORT": str(parsed.port or 5432),
        "PGDATABASE": dbname,
    }
    if parsed.username:
        env["PGUSER"] = parsed.username
    if parsed.password:
        env["PGPASSWORD"] = parsed.password
    return env, dbname


# Env vars pg_dump / psql / pg_restore legitimately need: PATH to find the
# binary, plus locale/timezone for correct output. Everything else in the
# parent process env (OPENAI_API_KEY, fingerbank keys, …) is deliberately
# NOT inherited by the subprocess (#10).
_SUBPROCESS_ENV_ALLOW = ("PATH", "HOME", "LANG", "LC_", "TZ", "TMPDIR")


def _pg_subprocess_env(pg_env: dict[str, str]) -> dict[str, str]:
    """A minimal environment for a Postgres CLI subprocess: an allowlisted
    slice of the parent env plus the PG* connection vars. Avoids leaking
    unrelated parent-process secrets into pg_dump/psql via ``/proc/<pid>/
    environ``."""
    base = {k: v for k, v in os.environ.items() if k.startswith(_SUBPROCESS_ENV_ALLOW)}
    base.update(pg_env)
    return base


# ── Archive building ───────────────────────────────────────────────────


def _leave_out_options(tables: Iterable[str]) -> list[str]:
    """``pg_dump`` keeps these tables and leaves out their rows (#6582)."""
    return [f"--exclude-table-data=public.{table}" for table in tables]


async def _run_pg_dump(
    out_path: Path, *, snapshot_id: str | None = None, leave_out: Iterable[str] = ()
) -> None:
    """Invoke ``pg_dump --format=custom --no-owner --no-privileges``
    against the configured database, writing to ``out_path``.

    ``--no-owner`` + ``--no-privileges`` strip role/grant clauses
    from the dump so a restore onto a fresh install with a
    different db role still works without manual editing.

    ``--format=custom`` (Phase 2a) replaces ``--format=plain`` as
    the default — it's the format ``pg_restore`` knows how to walk
    selectively (``--table=...`` filtering for selective restore
    in Phase 2b). Operators who want a human-readable SQL stream
    can still get one via ``pg_restore -f - database.dump``. Phase
    1 archives (plain SQL) stay restorable through the
    auto-detection path in :mod:`app.services.backup.restore`.

    ``snapshot_id`` (Phase 3) is an exported Postgres snapshot
    handle from a separate transaction. When set, pg_dump runs
    inside that transaction's view via ``--snapshot=<id>`` —
    used by the exclude-secrets diagnostic mode where the caller
    NULLs encrypted columns inside a REPEATABLE READ tx, exports
    a snapshot, hands it here, then ROLLBACKs after the dump
    completes so the live DB never observes the NULLed state.

    ``leave_out`` names tables whose rows are not dumped; the tables are.
    """
    pg_env, _dbname = _pg_env_from_url(str(settings.database_url))
    full_env = _pg_subprocess_env(pg_env)
    cmd = [
        "pg_dump",
        "--format=custom",
        "--no-owner",
        "--no-privileges",
        "--quote-all-identifiers",
        # No ``--clean`` / ``--if-exists``: a full restore clears
        # the whole schema itself before replaying (#1363 — the
        # archive's own DROPs never reached tables a later
        # migration added), and selective restore must not carry
        # a global cleanup at all.
        *_leave_out_options(leave_out),
        f"--file={out_path}",
    ]
    if snapshot_id:
        cmd.append(f"--snapshot={snapshot_id}")
    proc = await asyncio.create_subprocess_exec(
        *cmd,
        env=full_env,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        stdout, stderr = await asyncio.wait_for(
            proc.communicate(), timeout=_PG_DUMP_TIMEOUT_SECONDS
        )
    except TimeoutError as exc:
        proc.kill()
        await proc.wait()
        raise BackupArchiveError(f"pg_dump exceeded {_PG_DUMP_TIMEOUT_SECONDS}s timeout") from exc
    if proc.returncode != 0:
        # Surface the first ~1000 chars of pg_dump's stderr so
        # operators can debug "auth failed" vs. "version mismatch"
        # vs. "permission denied" without tailing logs.
        msg = (stderr.decode(errors="replace") or stdout.decode(errors="replace"))[:1000]
        raise BackupArchiveError(f"pg_dump failed (exit {proc.returncode}): {msg}")


async def _read_alembic_head(db: AsyncSession) -> str | None:
    try:
        row = await db.execute(text("SELECT version_num FROM alembic_version LIMIT 1"))
        return row.scalar()
    except Exception:
        # Fresh install / no alembic table — surface as None;
        # restore will still proceed, just without a version-skew
        # warning surface to fall back on.
        return None


def _readme_text(manifest: dict[str, Any]) -> str:
    dump_format = manifest.get("dump_format", "plain")
    dump_member = "database.dump" if dump_format == "custom" else "database.sql"
    dump_summary = (
        "pg_dump --format=custom (no-owner, no-privileges) — "
        "read with pg_restore --list / pg_restore --table=<name>"
        if dump_format == "custom"
        else "pg_dump --format=plain (no-owner, no-privileges)"
    )
    if manifest.get("keys_omitted") and not manifest.get("secrets_excluded"):
        secrets_summary = (
            "passphrase-wrapped envelope of archive metadata only. The\n"
            "                     dump is whole, but this install's keys are NOT\n"
            "                     included: restore it on the install that wrote it."
        )
    elif manifest.get("secrets_excluded"):
        secrets_summary = (
            "passphrase-wrapped envelope of archive metadata only. This is\n"
            "                     an exclude-secrets archive: credentials, keys and\n"
            "                     credential digests were scrubbed from the dump and\n"
            "                     the source install's SECRET_KEY is NOT included."
        )
    else:
        secrets_summary = (
            "passphrase-wrapped envelope containing the source\n"
            "                     install's SECRET_KEY (and credential_encryption_key\n"
            "                     if separately set). Required for cross-install\n"
            "                     restores to be able to read Fernet-encrypted rows.\n"
            "                     DO NOT lose your passphrase — there is no recovery."
        )
    # #5150: the restore note says what the restore does with THIS archive's
    # credentials. Only an archive that carries the source keys is rewrapped
    # (restore.py Phase 7 gates on ``platform_secret_key`` in secrets.enc).
    if manifest.get("secrets_excluded"):
        secrets_note = (
            "Secrets:\n"
            f"  Credentials, keys and credential digests were scrubbed from {dump_member}\n"
            "  and this archive carries no key. After restoring, re-enter the\n"
            "  integration and auth-provider credentials and reset local passwords.\n"
            "  A login or token inside an address or header is masked (*** or /\u2026):\n"
            "  enter the address again for blocklist feeds, webhooks, calendars,\n"
            "  backup targets and the APT proxy and sources.\n"
            "  There is no key to copy anywhere.\n"
            "  WARNING: every local password hash, session and API token was cleared,\n"
            "  so nobody can sign in after a restore until an account is recovered\n"
            "  on the host: python -m app.core.recover_admin in the api container or\n"
            "  pod (docs/TROUBLESHOOTING.md, Resetting the admin password).\n"
        )
    elif manifest.get("keys_omitted"):
        secrets_note = (
            "Secrets:\n"
            f"  Stored credentials in {dump_member} are encrypted with the keys of the\n"
            "  install that wrote this archive, and the archive does not carry them.\n"
            "  They open only on that install. Restored onto any other install they\n"
            "  cannot be re-encrypted and must be re-entered by hand.\n"
        )
    else:
        secrets_note = (
            "Secrets and cross-install restores:\n"
            f"  Stored credentials in {dump_member} are encrypted with the source\n"
            "  install's keys. When you restore onto a different install, the restore\n"
            "  decrypts each one with the key recovered from secrets.enc (using your\n"
            "  passphrase) and re-encrypts it under the destination's own keys. You do\n"
            "  NOT copy any key into the destination's .env or secret store, and you\n"
            "  should not: replacing the destination's keys afterwards would make the\n"
            "  re-encrypted credentials unreadable.\n"
            "  If the restore reports that the rewrap stopped part-way, run the restore\n"
            "  again or re-enter the affected credentials.\n"
            "  Same-install restores (the same keys) need no rewrap.\n"
        )
    left_out_note = ""
    if left_out := left_out_sections(manifest):
        left_out_note = (
            "\nLeft out:\n"
            "  This archive has no rows of these. They start empty after a restore:\n"
            + "".join(f"    {SECTIONS_BY_KEY[key].label}\n" for key in left_out)
        )
        if dump_format == "custom":
            # The restore does this itself (:mod:`.custom_script`).
            left_out_note += (
                "  Loading database.dump by hand with pg_restore needs this statement\n"
                "  between --section=data and --section=post-data:\n"
                + "".join(
                    f"    UPDATE {table} SET {column} = NULL;\n"
                    for table, column, _gone, _key in pointers_into_left_out()
                )
            )
    return f"""SpatiumDDI backup — {manifest.get("created_at", "(unknown time)")}

This archive contains a snapshot of one SpatiumDDI install:

  manifest.json   -  the table of contents below
  {dump_member}   -  {dump_summary}
  secrets.enc     -  {secrets_summary}

Source install:
  app version    {manifest.get("app_version", "?")}
  schema head    {manifest.get("schema_version", "?")}
  hostname       {manifest.get("hostname", "?")}

To restore: open SpatiumDDI on the destination install as a superadmin,
go to Administration -> Backup, on the Manual tab click "Restore from file",
upload this zip, supply your passphrase, type the confirmation phrase,
and click Apply. Restoring overwrites the destination install's data.

{secrets_note}{left_out_note}"""


async def _run_pg_dump_plain(out_path: Path, *, leave_out: Iterable[str] = ()) -> None:
    """Plain-format variant of :func:`_run_pg_dump` used by the
    exclude-secrets diagnostic mode (Phase 3). Writes SQL text so
    the caller can rewrite encrypted columns to empty bytes
    before zipping. ``pg_export_snapshot`` semantics
    don't help here — the exported snapshot reflects committed
    state, so a side transaction's uncommitted UPDATEs aren't
    visible to a separate pg_dump subprocess. Text post-processing
    is the simplest correct alternative.
    """
    pg_env, _dbname = _pg_env_from_url(str(settings.database_url))
    full_env = _pg_subprocess_env(pg_env)
    cmd = [
        "pg_dump",
        "--format=plain",
        "--no-owner",
        "--no-privileges",
        "--quote-all-identifiers",
        *_leave_out_options(leave_out),
        f"--file={out_path}",
    ]
    proc = await asyncio.create_subprocess_exec(
        *cmd,
        env=full_env,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        stdout, stderr = await asyncio.wait_for(
            proc.communicate(), timeout=_PG_DUMP_TIMEOUT_SECONDS
        )
    except TimeoutError as exc:
        proc.kill()
        await proc.wait()
        raise BackupArchiveError(f"pg_dump exceeded {_PG_DUMP_TIMEOUT_SECONDS}s timeout") from exc
    if proc.returncode != 0:
        msg = (stderr.decode(errors="replace") or stdout.decode(errors="replace"))[:1000]
        raise BackupArchiveError(f"pg_dump failed (exit {proc.returncode}): {msg}")


# What COPY's text format writes for the characters it escapes; a backslash
# before anything else stands for that character.
_COPY_ESCAPES = {"b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t", "v": "\v"}
_COPY_ESCAPE_RE = re.compile(r"\\(.)")


def _copy_unescape(raw: str) -> str:
    """A field of a plain-format COPY row as the value it stands for."""
    return _COPY_ESCAPE_RE.sub(lambda m: _COPY_ESCAPES.get(m.group(1), m.group(1)), raw)


def _copy_escape(value: str) -> str:
    out = value.replace("\\", r"\\")
    for letter, char in _COPY_ESCAPES.items():
        out = out.replace(char, "\\" + letter)
    return out


def _mask_copy_field(raw: str, plain: Any, row: dict[str, str]) -> str:
    """One ``PLAIN_CREDENTIAL_VALUES`` field, rewritten only if the mask
    changes it. A document that does not decode is left out as NULL rather
    than shipped unread."""
    value: Any = _copy_unescape(raw)
    if plain.is_json:
        try:
            value = json.loads(value)
        except ValueError:
            return r"\N"
    masked = plain.mask(value, row)
    if masked == value:
        return raw
    if masked is None:
        return r"\N"
    return _copy_escape(json.dumps(masked, separators=(",", ":")) if plain.is_json else masked)


# ``COPY "public"."foo" ("a", "b", ...) FROM stdin;`` — we use
# ``--quote-all-identifiers`` on the dump, so every name is wrapped in double
# quotes.
_COPY_HEADER_RE = re.compile(r'^COPY "(\w+)"\."(\w+)" \(([^)]+)\) FROM stdin;$')


def _scrub_dump_text(dump_text: str) -> str:
    """:func:`_scrub_dump_lines` over a dump that is already in memory."""
    return "".join(_scrub_dump_lines(io.StringIO(dump_text, newline="\n")))


def _scrub_dump_file(source: Path, target: Path, emptied: Iterable[tuple[str, str]] = ()) -> None:
    """:func:`_scrub_dump_lines` from one file to another, a line at a time, so
    the memory it takes does not grow with the dump (#6585).

    ``newline="\n"`` ends a line at the newline and nowhere else, and changes
    no line ending on the way through.
    """
    with (
        source.open(encoding="utf-8", newline="\n") as lines,
        target.open("w", encoding="utf-8", newline="\n") as out,
    ):
        out.writelines(_scrub_dump_lines(lines, emptied))


def _scrub_dump_lines(
    lines: Iterable[str], emptied: Iterable[tuple[str, str]] = ()
) -> Iterator[str]:
    """Walk a plain-format pg_dump and replace REDACTABLE Fernet-encrypted
    values with an empty placeholder — both the ``LargeBinary`` columns and
    the JSONB-embedded secrets registered in ``JSONB_ENCRYPTED_FIELDS``
    (backup-driver credentials, SNMPv3 passphrases, syslog TLS CAs, APT GPG
    keys + mirror passwords).

    Machine identity is scrubbed too, in the shape its reader treats as
    "absent, regenerate" rather than as an empty bytea (which would restore
    and then permanently break supervisor approval, #781): the appliance CA
    row is left out, the k3s join tokens, cluster kubeconfig and pairing-code
    reveal are written as NULL. Stored digests of a credential (local
    password hashes, API-token / session / pairing-code / agent-token
    digests) are NULLed or replaced with a value nothing hashes to. See
    ``SCRUB_*`` in :mod:`app.services.backup.rewrap`.

    A credential kept in clear inside an address or a config field
    (``PLAIN_CREDENTIAL_VALUES``) is masked, the host left readable.

    ``emptied`` names ``(table, column)`` pairs to write as NULL as well: the
    columns that point at rows this dump leaves out (#6582).

    Inside a ``COPY public.foo (col1, col2, ...) FROM stdin;`` →
    ``\\.`` block, columns are tab-separated and bytea values are
    serialised as ``\\x<hex>``. We replace those with ``\\x``
    (empty bytea); columns with empty-bytea defaults stay schema-
    valid.

    ``lines`` end at ``\n`` and nowhere else: COPY escapes every newline and
    carriage return inside a value, so one line is one row. It leaves other
    characters some readers take for a line end (``\x1c``, U+2028, ...) as
    they are, which is why ``str.splitlines`` must not cut the dump. A row
    whose column count is not its header's, or a data block that never ends,
    raises :class:`BackupArchiveError`: nothing is written that was not read.

    Issue #117 Phase 3 — exclude-secrets diagnostic mode.
    """
    from app.services.backup.rewrap import (  # noqa: PLC0415
        JSONB_ENCRYPTED_FIELDS,
        LEGACY_PLAINTEXT_SECRET_COLUMNS,
        PLAIN_CREDENTIAL_VALUES,
        SCRUB_CREDENTIAL_DIGEST_COLUMNS,
        SCRUB_NULLED_ENCRYPTED_COLUMNS,
        SCRUB_OMITTED_TABLES,
        _jsonb_secret_sites,
        redactable_columns,
    )

    # JSONB-embedded secrets, keyed by table → column → spec (#781). All of
    # them are operator-re-enterable (SNMPv3 passphrases, a syslog CA PEM,
    # APT GPG keys, a mirror password), so unlike the machine-identity
    # columns above they are safe to blank.
    jsonb_by_table: dict[str, dict[str, Any]] = {}
    for spec in JSONB_ENCRYPTED_FIELDS:
        jsonb_by_table.setdefault(spec.table.strip('"'), {})[spec.column] = spec

    by_table: dict[str, set[str]] = {}
    # Not every ENCRYPTED_COLUMNS entry: machine identity is NULLed or left
    # out below instead, because an empty bytea there restores and then
    # permanently breaks supervisor approval (#781).
    for table, _pk, enc_col in redactable_columns():
        bare = table.strip('"')
        by_table.setdefault(bare, set()).add(enc_col)
    # Plaintext leftovers of an expand/contract move (#1364): text, not
    # bytea, so they are written as NULL rather than an empty bytea.
    null_by_table: dict[str, set[str]] = {}
    for table, column in LEGACY_PLAINTEXT_SECRET_COLUMNS:
        null_by_table.setdefault(table, set()).add(column)
    for table, column in (*SCRUB_NULLED_ENCRYPTED_COLUMNS, *emptied):
        null_by_table.setdefault(table, set()).add(column)
    unmatchable_by_table: dict[str, set[str]] = {}
    for (table, column), mode in SCRUB_CREDENTIAL_DIGEST_COLUMNS.items():
        target = null_by_table if mode == "null" else unmatchable_by_table
        target.setdefault(table, set()).add(column)

    plain_by_table: dict[str, dict[str, Any]] = {}
    for plain in PLAIN_CREDENTIAL_VALUES:
        plain_by_table.setdefault(plain.table, {})[plain.column] = plain

    in_copy_table: str | None = None
    cols_to_scrub: list[int] = []
    cols_to_null: list[int] = []
    cols_to_unmatch: list[int] = []
    jsonb_cols: list[tuple[int, Any]] = []
    plain_cols: list[tuple[int, Any]] = []
    cols_list: list[str] = []
    omit_rows = False

    for text_line in lines:
        line = text_line.removesuffix("\n")
        end = text_line[len(line) :]
        if in_copy_table is None:
            m = _COPY_HEADER_RE.match(line)
            if m:
                # Every data block is followed, the ones with nothing to
                # clean too: none of their rows is then read as a header.
                schema, table = m.group(1), m.group(2)
                in_copy_table = table
                cols_list = [c.strip().strip('"') for c in m.group(3).split(",")]
                key = table if schema == "public" else ""
                scrub_set = by_table.get(key, set())
                cols_to_scrub = [i for i, c in enumerate(cols_list) if c in scrub_set]
                null_set = null_by_table.get(key, set())
                cols_to_null = [i for i, c in enumerate(cols_list) if c in null_set]
                unmatch_set = unmatchable_by_table.get(key, set())
                cols_to_unmatch = [i for i, c in enumerate(cols_list) if c in unmatch_set]
                jsonb_cols = [
                    (i, spec)
                    for i, c in enumerate(cols_list)
                    if (spec := jsonb_by_table.get(key, {}).get(c)) is not None
                ]
                plain_cols = [
                    (i, plain)
                    for i, c in enumerate(cols_list)
                    if (plain := plain_by_table.get(key, {}).get(c)) is not None
                ]
                omit_rows = key in SCRUB_OMITTED_TABLES
            yield text_line
        elif line == r"\.":
            in_copy_table = None
            yield text_line
        else:
            parts = line.split("\t")
            if len(parts) != len(cols_list):
                # Never the row itself: it may hold what is being left out.
                raise BackupArchiveError(
                    f'the exclude-secrets step cannot read a row of table "{in_copy_table}": '
                    f"it has {len(parts)} columns and the table's header names "
                    f"{len(cols_list)}. No archive was made."
                )
            if omit_rows:
                # The whole row is the secret (the appliance CA): leave it out.
                continue
            for i in cols_to_scrub:
                if parts[i] != r"\N":
                    parts[i] = r"\\x"
            for i in cols_to_null:
                parts[i] = r"\N"
            for i in cols_to_unmatch:
                if parts[i] != r"\N":
                    # Never a hex digest or a bcrypt hash, so no credential
                    # matches it; random so UNIQUE columns stay unique.
                    parts[i] = f"{SCRUBBED_DIGEST_PREFIX}{secrets.token_hex(16)}"
            for idx, spec in jsonb_cols:
                raw = parts[idx]
                if raw in (r"\N", ""):
                    continue
                try:
                    doc = json.loads(_copy_unescape(raw))
                except (json.JSONDecodeError, ValueError):
                    continue
                sites = _jsonb_secret_sites(spec, doc)
                if not sites:
                    continue
                for holder, key, _ciphertext in sites:
                    # ``None`` rather than ``""`` for the keyed entries: that
                    # is what the settings writers store when an operator
                    # clears a passphrase, so a scrubbed archive restores to
                    # "not configured" instead of "configured as empty".
                    # ``backup_target.config`` keeps ``""``, which is what it
                    # has always used and what its reader expects.
                    holder[key] = "" if spec.prefix else None
                parts[idx] = _copy_escape(json.dumps(doc, separators=(",", ":")))
            # After the encrypted fields, so a config column that holds both
            # is masked on top of its blanked values.
            row = dict(zip(cols_list, parts, strict=True))
            for idx, plain in plain_cols:
                if parts[idx] not in (r"\N", ""):
                    parts[idx] = _mask_copy_field(parts[idx], plain, row)
            yield "\t".join(parts) + end
    if in_copy_table is not None:
        raise BackupArchiveError(
            f'the exclude-secrets step found no end to the data of table "{in_copy_table}". '
            "No archive was made."
        )


async def build_backup_archive(
    db: AsyncSession,
    *,
    passphrase: str,
    passphrase_hint: str | None = None,
    exclude_secrets: bool = False,
    run_target_id: str | None = None,
    run_claimed_at: datetime | None = None,
    manifest_extra: dict[str, Any] | None = None,
    out_path: Path | None = None,
    omit_keys: bool = False,
    whole: bool = False,
) -> tuple[bytes, str]:
    """Build a complete backup zip in memory and return
    ``(archive_bytes, suggested_filename)``.

    Caller (the API endpoint) streams the bytes back to the
    operator. Filename pattern:
    ``spatiumddi-backup-{hostname}-{YYYYMMDD-HHMMSS}-{random}.zip``, with
    ``-own-{tag}`` before the suffix when ``run_target_id`` is given (#6578).

    ``exclude_secrets`` (Phase 3 diagnostic mode): the plain dump is
    post-processed by :func:`_scrub_dump_text` so every secret —
    Fernet-encrypted columns, JSONB-embedded secrets, machine
    identity and stored credential digests — is gone from it, and
    ``secrets.enc`` carries no keys. The live database is never
    touched. Restoring such an archive yields an install with empty
    credential fields — the operator re-enters integration /
    auth-provider creds and resets local passwords by hand. Useful
    for sharing snapshots with support / consultants without
    leaking the install's secrets. The manifest carries
    ``secrets_excluded: true`` so restore can show a heads-up.

    ``run_target_id`` is set by the scheduled / Run-now runner (#2097).
    The runner commits its ``in_progress`` claim BEFORE the dump, so
    this archive holds its own target in that state; the manifest
    records which target wrote it, and under which filename and node,
    so a restore can tell that claim is this very run's and settle it.
    ``run_claimed_at`` is the ``last_run_at`` the claim stamped; the
    restore matches it exactly, so recognising the claim does not
    depend on two clock readings agreeing.

    ``manifest_extra`` is merged into the manifest (the pre-upgrade
    snapshot of #5101 records its heads and releases there). ``out_path``
    writes the zip to disk instead of building it in memory and returns
    ``(b"", filename)``: the migrate Job that takes the snapshot has a
    small memory limit and no business holding a whole database in RAM.

    ``omit_keys`` leaves the install's keys out of ``secrets.enc`` while the
    dump stays whole (unlike ``exclude_secrets``, which scrubs it): for an
    archive whose passphrase is not a secret, restored onto the install that
    wrote it, where the rows decrypt under the key already in place.

    A backup leaves out the rows of the sections that say so (the query and
    activity logs, the metric samples, the agent ingest receipts, the nmap
    history; :func:`.sections.left_out_section_keys`), so they start empty
    after a restore (#6582). ``whole`` leaves nothing out: for an operator who
    asks for it, and for the copies the product makes to put this same install
    back (the pre-restore safety dump, the pre-upgrade snapshot).
    """
    if not passphrase:
        raise BackupArchiveError("passphrase is required to build a backup")
    if hint_reveals_passphrase(passphrase, passphrase_hint):
        # The write paths refuse this; a target saved before they did
        # can still hold it. Dropped rather than raised so the schedule
        # keeps producing backups — the hint is a convenience, the
        # backup is not. Never log the hint itself.
        logger.warning("backup_hint_contains_passphrase_dropped")
        passphrase_hint = None
    schema_head = await _read_alembic_head(db)
    hostname = socket.gethostname()
    created_at = datetime.now(UTC)
    safe_host = (
        "".join(c if c.isalnum() or c in "-_" else "-" for c in hostname).strip("-") or "spatiumddi"
    )
    timestamp = created_at.strftime("%Y%m%d-%H%M%S")
    # One-second resolution alone collided (#1571): two runs in the
    # same second — two targets sharing a destination, or a manual
    # run racing the schedule — wrote the SAME filename with
    # different passphrases, and the survivor would not decrypt with
    # the overwritten target's passphrase while both runs reported
    # success. A short random suffix makes each name unique.
    filename = f"spatiumddi-backup-{safe_host}-{timestamp}-{secrets.token_hex(3)}.zip"
    # #6578 — an archive written for a destination says so in its name, the
    # only thing retention can read off a listing. A manual download has no
    # destination and stays untagged, so no sweep ever deletes it.
    if run_target_id is not None:
        tag = await ownership.target_tag(db, run_target_id)
        if tag is not None:
            filename = ownership.with_tag(filename, tag)

    # Exclude-secrets archives use plain SQL format (Phase 3) so
    # the post-dump text scrub can find + replace encrypted column
    # values directly. Selective restore on a stripped archive
    # makes no sense (you're starting fresh by definition), so
    # giving up custom-format on this path is fine.
    dump_format = "plain" if exclude_secrets else "custom"

    left_out = [] if whole else left_out_section_keys()
    leave_out = tables_for_sections(left_out)

    manifest: dict[str, Any] = {
        "format": "spatiumddi-backup",
        # Phase 2a bumps to ``format_version: 2`` because the dump
        # member name changed from ``database.sql`` to
        # ``database.dump`` and ``dump_format`` is now declared
        # explicitly. Restore detects + handles both versions —
        # Phase 1 archives stay restorable.
        "format_version": 2,
        # Either ``"plain"`` (Phase 1 / Phase 3 exclude-secrets,
        # ``database.sql`` member) or ``"custom"`` (Phase 2+,
        # ``database.dump`` member). The restore-side
        # auto-detection still falls back on member-name sniffing
        # for archives missing this field.
        "dump_format": dump_format,
        "app_version": settings.version,
        "schema_version": schema_head,
        "hostname": hostname,
        "created_at": created_at.isoformat(),
        # The sections (:mod:`.sections`) whose rows are in the dump, and
        # those it leaves out (#6582). A release before that wrote
        # ``["all_persistent"]`` and no ``excluded_sections``, and held
        # everything.
        "included_sections": [s.key for s in SECTIONS if s.key not in left_out],
        "excluded_sections": left_out,
        "secret_passphrase_hint": (passphrase_hint or "").strip()[:200],
        # Phase 3: when set, every secret was scrubbed at dump time
        # (see ``_scrub_dump_text``) and secrets.enc carries no keys.
        # Operators restoring it must re-enter integration /
        # auth-provider creds and reset local passwords by hand.
        "secrets_excluded": bool(exclude_secrets),
    }
    if omit_keys:
        manifest["keys_omitted"] = True
    if manifest_extra:
        manifest.update(manifest_extra)
    if run_target_id is not None:
        # #2097 — which backup target's run wrote this archive. Read
        # back by ``reconcile_restored_run_claims``; absent on a manual
        # download, which claims no target.
        manifest["run"] = {
            "target_id": str(run_target_id),
            "filename": filename,
            "node": settings.node_name or None,
            "claimed_at": run_claimed_at.isoformat() if run_claimed_at else None,
        }

    # secrets.enc bundles enough metadata for an offline operator to
    # know what they're decrypting, plus the SECRET_KEY they need to
    # restore on a different install. A ``secrets_excluded`` archive
    # carries no keys: every value they decrypt has been scrubbed, so
    # they would add nothing to a restore and would hand whoever holds
    # the archive the key to this install's live credentials, sessions
    # and agent tokens. The envelope stays, since restore verifies the
    # passphrase against it.
    secrets_payload: dict[str, Any] = {}
    if not exclude_secrets and not omit_keys:
        secrets_payload["platform_secret_key"] = settings.secret_key
        secrets_payload["platform_credential_encryption_key"] = (
            settings.credential_encryption_key or ""
        )
    secrets_payload |= {
        "schema_version": schema_head,
        "app_version": settings.version,
        "created_at": created_at.isoformat(),
        "hostname": hostname,
    }
    secrets_envelope = encrypt_secrets(
        secrets_payload,
        passphrase=passphrase,
        hint=passphrase_hint,
    )

    with tempfile.TemporaryDirectory(prefix="spatium-backup-") as tmpdir:
        if exclude_secrets:
            # Phase 3 exclude-secrets: emit plain SQL, then copy it with
            # the secret values replaced, a line at a time and in a thread
            # (#6585). Live DB is never touched.
            raw_path = Path(tmpdir) / "database.raw.sql"
            await _run_pg_dump_plain(raw_path, leave_out=leave_out)
            dump_path = Path(tmpdir) / "database.sql"
            # What points at a row that is left out is emptied on the same
            # pass. In a custom dump, which cannot be edited, the restore
            # does it (:mod:`.custom_script`).
            emptied = [(p[0], p[1]) for p in pointers_into_left_out()] if left_out else []
            await asyncio.to_thread(_scrub_dump_file, raw_path, dump_path, emptied)
            raw_path.unlink()
            dump_member = "database.sql"
        else:
            # ``database.dump`` is the Phase 2+ member name (custom
            # format). The restore-side reader still falls back on
            # ``database.sql`` for Phase 1 archives.
            dump_path = Path(tmpdir) / "database.dump"
            await _run_pg_dump(dump_path, leave_out=leave_out)
            dump_member = "database.dump"
        # Building the zip in memory (unless ``out_path`` is given) keeps the StreamingResponse
        # path simple — install sizes that legitimately need
        # disk-backed assembly are well past Phase 1's target.
        buf: io.BytesIO | Path = io.BytesIO() if out_path is None else out_path

        def _write_zip() -> None:
            with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                zf.writestr(
                    "manifest.json",
                    json.dumps(manifest, indent=2, sort_keys=True),
                )
                zf.write(dump_path, arcname=dump_member)
                zf.writestr("secrets.enc", secrets_envelope)
                zf.writestr("README.txt", _readme_text(manifest))

        # Compressing a large dump takes seconds: off the event loop.
        await asyncio.to_thread(_write_zip)
        archive_bytes = buf.getvalue() if isinstance(buf, io.BytesIO) else b""
        archive_size = len(archive_bytes) or (out_path.stat().st_size if out_path else 0)

    logger.info(
        "backup_archive_built",
        bytes=archive_size,
        hostname=hostname,
        schema_version=schema_head,
        left_out=left_out,
    )
    return archive_bytes, filename


# ── Archive reading ────────────────────────────────────────────────────

# What reading the members of an uploaded zip raises when the archive is
# damaged or foreign, besides ``BadZipFile`` (#1426). A corrupt deflate stream
# raises ``zlib.error``, and one that ends early ``EOFError``. A corrupt bzip2
# or LZMA member raises ``OSError`` or ``lzma.LZMAError``, a member compressed
# with a method zipfile cannot read ``NotImplementedError``, and an encrypted
# member ``RuntimeError`` (a password is required). A manifest that is not
# UTF-8 JSON raises ``UnicodeDecodeError`` or ``json.JSONDecodeError``. Every one
# is a malformed archive to the operator, a refusal with its reason, not a 500.
_MALFORMED_ARCHIVE_ERRORS: tuple[type[Exception], ...] = (
    zipfile.BadZipFile,
    zlib.error,
    EOFError,
    OSError,
    lzma.LZMAError,
    NotImplementedError,
    RuntimeError,
    UnicodeDecodeError,
    json.JSONDecodeError,
)
# The pre-flight opens manifest.json by name, so a zip without one is a
# KeyError there.
_MALFORMED_MANIFEST_ERRORS: tuple[type[Exception], ...] = (KeyError, *_MALFORMED_ARCHIVE_ERRORS)


def read_backup_manifest(archive_bytes: bytes) -> dict[str, Any]:
    """Pull just ``manifest.json`` out of an archive without
    extracting the rest. Used by the restore endpoint's pre-flight
    so the operator can preview "this archive is from version X /
    schema Y" before they type the confirmation phrase.
    """
    try:
        with zipfile.ZipFile(io.BytesIO(archive_bytes), "r") as zf:
            with zf.open("manifest.json") as fh:
                manifest = json.loads(fh.read().decode("utf-8"))
    except _MALFORMED_MANIFEST_ERRORS as exc:
        raise BackupArchiveError(f"archive is malformed: {exc}") from exc
    if not isinstance(manifest, dict):
        raise BackupArchiveError("manifest.json is not a JSON object")
    return manifest


def left_out_sections(manifest: dict[str, Any]) -> list[str]:
    """The sections whose rows this archive does not hold (#6582), in the
    catalogue's order. Empty for an archive of an older release, which held
    everything and said nothing."""
    said = manifest.get("excluded_sections")
    return [s.key for s in SECTIONS if s.key in said] if isinstance(said, list) else []


def resolve_dump_format(manifest: dict[str, Any], names: set[str]) -> str | None:
    """``"plain"`` / ``"custom"`` for an archive, or None when neither
    the manifest nor the member names say.

    The manifest's ``dump_format`` wins; an archive that pre-dates the
    field is sniffed by member name (``database.dump`` → custom,
    ``database.sql`` → plain). ``format_version`` says nothing about it:
    every archive since Phase 2a is version 2, an *Exclude secrets* one
    included, and that one is plain SQL (#2201). The restore and the
    manifest preview both answer through here, so the console's "can this
    be restored selectively?" and the restore's refusal cannot disagree.
    """
    declared = manifest.get("dump_format")
    if declared in ("plain", "custom"):
        return str(declared)
    if "database.dump" in names:
        return "custom"
    if "database.sql" in names:
        return "plain"
    return None


def archive_member_refusal(manifest: dict[str, Any], names: set[str]) -> str | None:
    """Why the restore refuses an archive for what it lacks, or None.

    ``secrets.enc`` must be present and the dump must be resolvable and
    present under the member the resolved format names. The restore
    (:func:`extract_archive_members`) and the manifest preview both answer
    through here (#2949), so the console never offers a restore the API
    then refuses.
    """
    if "secrets.enc" not in names:
        return "archive is missing required member: secrets.enc"
    resolved = resolve_dump_format(manifest, names)
    if resolved is None:
        return (
            "archive is missing the database dump member "
            "(neither database.dump nor database.sql present)"
        )
    dump_member = "database.dump" if resolved == "custom" else "database.sql"
    if dump_member not in names:
        return f"archive declares dump_format={resolved!r} but member {dump_member!r} is missing"
    return None


def preview_backup_archive(
    archive_bytes: bytes,
) -> tuple[dict[str, Any], str | None, str | None]:
    """``(manifest, dump_format, refusal)`` without inflating the dump. For
    the restore preview: the manifest as :func:`read_backup_manifest` reads
    it, the dump format the restore will act on (None when the archive does
    not say), and the reason the restore would refuse the archive for a
    missing member, an unsupported ``format_version`` or a schema head this
    install cannot migrate forward (None when it would go ahead). The
    restore's own checks, not a parallel copy (#2949, #3287)."""
    manifest = read_backup_manifest(archive_bytes)
    try:
        with zipfile.ZipFile(io.BytesIO(archive_bytes), "r") as zf:
            names = set(zf.namelist())
    except _MALFORMED_MANIFEST_ERRORS as exc:
        raise BackupArchiveError(f"archive is malformed: {exc}") from exc
    from app.services.backup.migrations import schema_direction_error  # noqa: PLC0415
    from app.services.backup.restore import format_version_refusal  # noqa: PLC0415

    # The restore's pre-destructive schema direction check (#3287), run on
    # the manifest's head. An archive whose head is blank is left to the
    # restore, which reads it from secrets.enc after decrypting.
    refusal = (
        archive_member_refusal(manifest, names)
        or format_version_refusal(manifest.get("format_version"))
        or schema_direction_error(manifest.get("schema_version"))
    )
    return manifest, resolve_dump_format(manifest, names), refusal


def manifest_preview_payload(archive_bytes: bytes) -> dict[str, Any]:
    """The manifest-preview response body for an archive's bytes.

    One builder for the uploaded-archive preview and the destination
    archive preview (#2222), so the two cannot answer differently about
    the dump format a restore will act on. Raises
    :class:`BackupArchiveError` for an archive that is not a readable zip.
    """
    manifest, dump_format, refusal = preview_backup_archive(archive_bytes)
    return {
        "manifest": manifest,
        "archive_bytes": len(archive_bytes),
        "format_recognised": manifest.get("format") == "spatiumddi-backup",
        # The dump format the restore will act on, resolved by the same
        # helper the restore uses (#2201). A selective restore needs
        # ``custom``; the console reads ``selective_restore_supported``
        # rather than inferring it from ``format_version``, which is 2 for
        # an Exclude-secrets archive whose dump is plain SQL.
        "dump_format": dump_format,
        "selective_restore_supported": dump_format == "custom",
        # Whether the restore would accept this archive at all, and if not
        # why (#2949): the restore's own refusals for a missing dump, a
        # missing secrets.enc, a format_version this build cannot read, or a
        # recorded schema head it cannot migrate forward (#3287).
        "restorable": refusal is None,
        "restore_refusal": refusal,
        # An Exclude-secrets archive restores to an install nobody can sign
        # in to (password hashes, sessions and token digests are scrubbed),
        # so the console confirms it before Apply (#5433).
        "secrets_excluded": bool(manifest.get("secrets_excluded")),
        # Sections this archive has no rows of (#6582): empty after a full
        # restore, and nothing to restore on their own.
        "left_out_sections": left_out_sections(manifest),
    }


def extract_archive_members(
    archive_bytes: bytes,
) -> tuple[dict[str, Any], bytes, str, bytes]:
    """Pull ``(manifest_dict, database_bytes, dump_format,
    secrets_enc_bytes)`` out of an archive in one pass.

    ``dump_format`` is ``"plain"`` (Phase 1 archives — the bytes
    are SQL text, restore via psql) or ``"custom"`` (Phase 2+
    archives — bytes are pg_restore's binary format). Detection
    walks the manifest's explicit ``dump_format`` field first;
    falls back on member-name sniffing (``database.sql`` →
    plain, ``database.dump`` → custom) for archives that pre-date
    the manifest field.
    """
    try:
        with zipfile.ZipFile(io.BytesIO(archive_bytes), "r") as zf:
            names = set(zf.namelist())
            if "manifest.json" not in names:
                raise BackupArchiveError("archive is missing required member: manifest.json")
            if "secrets.enc" not in names:
                raise BackupArchiveError("archive is missing required member: secrets.enc")
            manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
            if not isinstance(manifest, dict):
                raise BackupArchiveError("manifest.json is not a JSON object")
            # Format detection — manifest field if present, otherwise
            # member-name sniffing. The same rule the manifest preview
            # applies (#2949), so the two cannot disagree.
            reason = archive_member_refusal(manifest, names)
            if reason is not None:
                raise BackupArchiveError(reason)
            resolved = resolve_dump_format(manifest, names)
            assert resolved is not None  # archive_member_refusal covered None
            dump_format = resolved
            dump_member = "database.dump" if dump_format == "custom" else "database.sql"
            # Refuse on the DECLARED size before inflating anything
            # (#1568): the archive is untrusted until the passphrase
            # check passes, and ``zf.read`` would materialise the
            # whole member in memory — a crafted header is a zip bomb
            # aimed at the api.
            declared_size = zf.getinfo(dump_member).file_size
            if declared_size > _MAX_DUMP_MEMBER_BYTES:
                raise BackupArchiveError(
                    f"archive's database member {dump_member!r} declares "
                    f"{declared_size} bytes uncompressed, which exceeds the "
                    f"{_MAX_DUMP_MEMBER_BYTES}-byte cap — refusing to read it"
                )
            db_bytes = zf.read(dump_member)
            secrets_enc = zf.read("secrets.enc")
    except _MALFORMED_ARCHIVE_ERRORS as exc:
        raise BackupArchiveError(f"archive is malformed: {exc}") from exc
    return manifest, db_bytes, dump_format, secrets_enc
