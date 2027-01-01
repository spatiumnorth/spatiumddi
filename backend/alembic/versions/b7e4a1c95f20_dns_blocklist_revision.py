"""dns_blocklist_revision: a value that moves on every block list write (#7245)

The DNS memory alert counted every block list entry again each minute. The
estimate now keeps its counts until an entry or an exception changes, and
this is how every process learns that one did: statement triggers on the two
tables write a new random row, whatever wrote (ORM, raw SQL, ``COPY``, a
cascade, ``TRUNCATE``). Which lists are enabled or assigned is read live and
needs no trigger.

One row is seeded so an install that upgrades can store its first count before
any list changes.

Revision ID: b7e4a1c95f20
Revises: d2f8b6a4c917
Create Date: 2026-12-30 09:00:00.000000
"""

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision = "b7e4a1c95f20"
down_revision = "d2f8b6a4c917"
branch_labels = None
depends_on = None

TABLES = ("dns_blocklist_entry", "dns_blocklist_exception")

FUNCTION = """
CREATE OR REPLACE FUNCTION dns_blocklist_bump_revision() RETURNS trigger AS $$
DECLARE
    fresh uuid := gen_random_uuid();
BEGIN
    IF current_setting('spatium.blocklist_changed', true) = 'on' THEN
        RETURN NULL;
    END IF;
    INSERT INTO public.dns_blocklist_revision (revision) VALUES (fresh);
    DELETE FROM public.dns_blocklist_revision WHERE revision IN (
        SELECT revision FROM public.dns_blocklist_revision
        WHERE revision <> fresh FOR UPDATE SKIP LOCKED
    );
    PERFORM set_config('spatium.blocklist_changed', 'on', true);
    RETURN NULL;
END
$$ LANGUAGE plpgsql
"""


def upgrade() -> None:
    op.create_table(
        "dns_blocklist_revision",
        sa.Column(
            "revision",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("revision"),
    )
    op.execute("INSERT INTO dns_blocklist_revision DEFAULT VALUES")
    op.execute(FUNCTION)
    # CREATE TRIGGER waits for writers only (readers go on); env.py's lock
    # timeout and retry keep a running feed refresh from queueing others.
    for table in TABLES:
        op.execute(
            f"CREATE TRIGGER {table}_revision "
            f"AFTER INSERT OR UPDATE OR DELETE OR TRUNCATE ON {table} "
            "FOR EACH STATEMENT EXECUTE FUNCTION dns_blocklist_bump_revision()"
        )


def downgrade() -> None:
    for table in TABLES:
        op.execute(f"DROP TRIGGER IF EXISTS {table}_revision ON {table}")
    op.execute("DROP FUNCTION IF EXISTS dns_blocklist_bump_revision()")
    op.drop_table("dns_blocklist_revision")
