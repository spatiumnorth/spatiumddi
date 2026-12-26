"""The temporary database account a restore drill runs under.

A drill replays SQL that came from a backup destination. Run as the
application's own role, that SQL could do to the live database whatever the
application can. So each drill gets a role of its own, which owns the
scratch database and nothing else: the replay, the keeper connection and the
assertions all log in as it, and it is dropped with the database. The role
and the database carry the same name.

Making one needs a superuser, or ``CREATEDB`` + ``CREATEROLE`` on PostgreSQL
16 or later. Where neither holds the drill does not run; there is no other
way for it to run.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
from datetime import UTC, datetime, timedelta

from sqlalchemy.engine import make_url

from app.config import settings
from app.services.backup.archive import _pg_env_from_url, _pg_subprocess_env

#: How every "no account can be made" reason starts. Recovery readiness reads
#: it off the drill row to report the destination as unverified.
REFUSAL_PREFIX = (
    "This drill did not run: SpatiumDDI cannot use the temporary database "
    "account a drill runs under."
)

# Keeper, replay and assertions, with room for a backend that is still closing.
_CONNECTION_LIMIT = 6

_SSL_MODES = ("disable", "allow", "prefer", "require", "verify-ca", "verify-full")


def refusal_reason(
    *, superuser: bool, createdb: bool, createrole: bool, version: int, role: str
) -> str | None:
    """Why a drill cannot make its account on this server, or None."""
    if superuser or (createdb and createrole and version >= 160000):
        return None
    if settings.appliance_mode:
        return (
            f"{REFUSAL_PREFIX} The appliance's database has not yet given SpatiumDDI "
            "the right to create it. That happens by itself shortly after an upgrade, "
            "and the next drill then runs. If it keeps failing, check that the "
            "database cluster is healthy."
        )
    if version < 160000:
        return (
            f"{REFUSAL_PREFIX} Before PostgreSQL 16 that takes a superuser, and the "
            f'role "{role}" is not one (server version {version // 10000}). Connect '
            "as a superuser, or move to PostgreSQL 16 or later."
        )
    quoted = role.replace('"', '""')
    return (
        f'{REFUSAL_PREFIX} The role "{role}" may not create it. As a database '
        f'superuser, run: ALTER ROLE "{quoted}" CREATEDB CREATEROLE; '
        "(With the Helm chart's CloudNativePG database, keep "
        "postgresql.cnpg.appRoleCreateDb true instead: the operator grants both.)"
    )


def login_refusal(error: str) -> str:
    """The reason when the account was made but could not log in."""
    return (
        f"{REFUSAL_PREFIX} The account was created but could not log in, which "
        "usually means a connection pooler or pg_hba.conf admits named users only "
        f"({error[:300]})."
    )


def scram_verifier(password: str) -> str:
    """``password`` as PostgreSQL stores it, so the statement that creates the
    role never carries the password itself into a server log."""
    salt = secrets.token_bytes(16)
    iterations = 4096
    salted = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)
    stored = hashlib.sha256(hmac.digest(salted, b"Client Key", "sha256")).digest()
    server = hmac.digest(salted, b"Server Key", "sha256")
    b64 = lambda raw: base64.b64encode(raw).decode("ascii")  # noqa: E731
    return f"SCRAM-SHA-256${iterations}:{b64(salt)}${b64(stored)}:{b64(server)}"


def create_statements(name: str, password: str, *, creator_is_superuser: bool) -> str:
    """SQL that makes the role ``name``; one ``psql --command``, one transaction."""
    until = (datetime.now(UTC) + timedelta(days=1)).isoformat()
    sql = (
        f"CREATE ROLE \"{name}\" LOGIN PASSWORD '{scram_verifier(password)}' "
        "NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION "
        f"CONNECTION LIMIT {_CONNECTION_LIMIT} VALID UNTIL '{until}';"
    )
    if not creator_is_superuser:
        # Needed to give it the scratch database, to end its sessions and to
        # drop that database again.
        sql += f' GRANT "{name}" TO CURRENT_USER WITH INHERIT TRUE, SET TRUE;'
    return sql


def account_url(live_db_url: str, name: str, password: str) -> str:
    """The live URL with the drill's account in it: same server, same
    driver options (``?ssl=require`` and friends)."""
    return (
        make_url(live_db_url)
        .set(username=name, password=password)
        .render_as_string(hide_password=False)
    )


def child_env(account_db_url: str, *, database: str) -> dict[str, str]:
    """The environment of a replay process: the drill's account, the scratch
    database, and the TLS settings the live connection uses. Nothing of the
    live role's."""
    pg_env, _dbname = _pg_env_from_url(account_db_url)
    pg_env["PGDATABASE"] = database
    pg_env["PGPASSFILE"] = os.devnull
    pg_env.update({k: v for k, v in os.environ.items() if k.startswith("PGSSL")})
    query = make_url(account_db_url).query
    mode = query.get("sslmode") or query.get("ssl")
    if mode in _SSL_MODES:
        pg_env["PGSSLMODE"] = str(mode)
    return _pg_subprocess_env(pg_env)
