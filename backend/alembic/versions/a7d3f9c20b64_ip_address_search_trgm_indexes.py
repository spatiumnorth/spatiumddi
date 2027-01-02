"""Trigram indexes for the other three address search columns (#6821)

``GET /ipam/addresses/search?q=`` ORs ``q`` over five expressions of
``ip_address``. ``f4b91d38a70c`` indexed ``hostname`` and ``description``; one
arm of an OR without an index makes PostgreSQL ignore the others and read the
whole table, for the count and again for the page. These are the other three,
spelled as the query spells them: the planner matches an expression index by
comparing the parsed expression.

Built CONCURRENTLY, as ``e3a9c5d17f48`` was, so writes carry on while the
previous release is still serving; the upgrade waits for the three builds. A
build that fails part-way leaves an INVALID index of that name, which
``IF NOT EXISTS`` would keep: it is dropped first. The table is analyzed
afterwards, so the planner has figures for the two expressions.

Like ``f4b91d38a70c``, an install that cannot create ``pg_trgm`` upgrades
without the indexes and keeps the slow search.

Revision ID: a7d3f9c20b64
Revises: c6157a9e0d24
Create Date: 2026-12-27 12:00:00.000000
"""

import sqlalchemy as sa
import structlog

from alembic import op

revision = "a7d3f9c20b64"
down_revision = "c6157a9e0d24"
branch_labels = None
depends_on = None

logger = structlog.get_logger(__name__)

# (index name, indexed expression)
_INDEXES: tuple[tuple[str, str], ...] = (
    ("ix_trgm_ip_address_host", "(host(address))"),
    ("ix_trgm_ip_address_fqdn", "fqdn"),
    ("ix_trgm_ip_address_mac_text", "(CAST(mac_address AS varchar))"),
)


def _has_pg_trgm() -> bool:
    if op.get_context().as_sql:
        return True
    bind = op.get_bind()
    if bind.exec_driver_sql("SELECT 1 FROM pg_extension WHERE extname = 'pg_trgm'").scalar():
        return True
    try:
        bind.exec_driver_sql("CREATE EXTENSION IF NOT EXISTS pg_trgm")
    except Exception as exc:  # noqa: BLE001 — degrade, never fail the upgrade
        logger.warning("search_trgm_extension_unavailable", error=str(exc))
        return False
    return True


def _is_invalid(name: str) -> bool:
    if op.get_context().as_sql:
        return False
    return bool(
        op.get_bind()
        .execute(
            sa.text(
                "SELECT 1 FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid "
                "WHERE c.relname = :name AND c.relnamespace = to_regnamespace(current_schema()) "
                "AND NOT i.indisvalid"
            ),
            {"name": name},
        )
        .first()
    )


def upgrade() -> None:
    # CONCURRENTLY cannot run in a transaction. Autocommit also means a refused
    # CREATE EXTENSION leaves no aborted transaction behind.
    with op.get_context().autocommit_block():
        if not _has_pg_trgm():
            return
        for name, expression in _INDEXES:
            if _is_invalid(name):
                op.execute(f"DROP INDEX CONCURRENTLY IF EXISTS {name}")
            op.execute(
                f"CREATE INDEX CONCURRENTLY IF NOT EXISTS {name} "
                f"ON ip_address USING gin ({expression} gin_trgm_ops)"
            )
        # An expression index has no statistics until the table is analyzed,
        # and autovacuum only does that after enough rows have changed.
        op.execute("ANALYZE ip_address")


def downgrade() -> None:
    with op.get_context().autocommit_block():
        for name, _expression in _INDEXES:
            op.execute(f"DROP INDEX CONCURRENTLY IF EXISTS {name}")
