"""No secret reaches a handbook (#6031).

Three checks: the collector's column allow-list names no secret column; a
canary in every secret column, JSONB secret field and backup-destination
secret is absent from the whole-install Markdown and PDF; and a collector
pointed at a secret column is caught by that same search.

The canary set is built from the rewrap registries, the backup destination
field specs and the mapped metadata, so a new secret column is covered the day
it is added.
"""

from __future__ import annotations

import datetime as dt
import json
import uuid
from typing import Any

import pytest
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.base import Base
from app.services.backup.rewrap import ENCRYPTED_COLUMNS, JSONB_ENCRYPTED_FIELDS
from app.services.backup.targets import DESTINATIONS
from app.services.handbook import collect
from app.services.handbook.build import Options, build
from app.services.handbook.markdown import render_markdown, render_zip
from app.services.handbook.pdf import render_pdf
from app.services.support_bundle.scrub import looks_secret_key
from tests._handbook_seed import make_user, seed
from tests.test_handbook import _pdf_text

_MARK = "CNRY"


def _secret_columns() -> set[tuple[str, str]]:
    """Every ``(table, column)`` that holds, or by its name holds, a secret."""
    out = {(table.strip('"'), column) for table, _, column in ENCRYPTED_COLUMNS}
    out |= {(spec.table, spec.column) for spec in JSONB_ENCRYPTED_FIELDS}
    for table in Base.metadata.tables.values():
        for column in table.columns:
            if isinstance(column.type, sa.LargeBinary):
                out.add((table.name, column.name))
            elif isinstance(column.type, sa.String | sa.Text) and looks_secret_key(column.name):
                out.add((table.name, column.name))
    return out


def test_allow_list_names_no_secret_column() -> None:
    secret = _secret_columns()
    for model, names in collect.ALLOWED.items():
        table = model.__table__  # type: ignore[attr-defined]
        for name in names:
            column = table.columns[name]
            assert (table.name, name) not in secret, f"{table.name}.{name}"
            assert not isinstance(column.type, sa.LargeBinary), f"{table.name}.{name}"


def _value(column: sa.Column[Any]) -> Any:
    kind = column.type
    if isinstance(kind, sa.Enum):
        return kind.enums[0]
    if isinstance(kind, sa.String | sa.Text):
        length = getattr(kind, "length", None) or 40
        return uuid.uuid4().hex[: min(length, 32)]
    if isinstance(kind, sa.Boolean):
        return False
    if isinstance(kind, sa.Integer | sa.Numeric | sa.Float):
        return 1
    if isinstance(kind, sa.DateTime):
        return dt.datetime.now(dt.UTC)
    if isinstance(kind, sa.Date):
        return dt.date.today()
    if isinstance(kind, sa.LargeBinary):
        return b"x"
    if isinstance(kind, postgresql.UUID | sa.Uuid):
        return uuid.uuid4()
    if isinstance(kind, postgresql.INET):
        return "192.0.2.1"
    if isinstance(kind, postgresql.CIDR):
        return "192.0.2.0/24"
    if isinstance(kind, postgresql.MACADDR):
        return "02:00:00:00:00:09"
    if isinstance(kind, postgresql.ARRAY):
        return []
    if isinstance(kind, postgresql.JSONB | sa.JSON):
        return {}
    return "x"


async def _plant(db: AsyncSession) -> list[str]:
    """Put a unique marker in every secret column, on every existing row of its
    table (or one made for it). Returns the markers."""
    marks: list[str] = []

    def mark() -> str:
        marks.append(f"{_MARK}{len(marks):04d}Z")
        return marks[-1]

    by_table: dict[str, dict[str, Any]] = {}
    for table_name, column_name in sorted(_secret_columns()):
        column = Base.metadata.tables[table_name].columns[column_name]
        values = by_table.setdefault(table_name, {})
        if isinstance(column.type, sa.LargeBinary):
            values[column_name] = mark().encode()
        elif isinstance(column.type, sa.String | sa.Text):
            length = getattr(column.type, "length", None)
            if length is None or length >= 9:
                values[column_name] = mark()
    for spec in JSONB_ENCRYPTED_FIELDS:
        if spec.shape == "list":
            by_table[spec.table][spec.column] = [{key: mark() for key in spec.keys}]
        else:
            by_table[spec.table][spec.column] = {"secret_field": spec.prefix + mark()}
    # Every destination's secret fields, under the names its driver reads.
    by_table["backup_target"]["config"] = {
        f"{kind}_{f.name}": mark()
        for kind, driver in sorted(DESTINATIONS.items())
        for f in driver.config_fields
        if f.secret
    }

    # Rows are made without their parents or their CHECK rules: only the
    # column values matter. Nothing here is committed, so the rollback at the
    # end of the test puts the constraints back.
    await db.execute(sa.text("SET LOCAL session_replication_role = replica"))
    checks = (
        await db.execute(
            sa.text(
                "SELECT conrelid::regclass::text, conname FROM pg_constraint "
                "WHERE contype = 'c' AND coninhcount = 0 AND conrelid <> 0"
            )
        )
    ).all()
    for relation, constraint in checks:
        if relation.strip('"') in by_table:
            await db.execute(sa.text(f'ALTER TABLE {relation} DROP CONSTRAINT "{constraint}"'))
    for table_name, values in sorted(by_table.items()):
        if not values:
            continue
        table = Base.metadata.tables[table_name]
        exists = (await db.execute(sa.select(sa.literal(1)).select_from(table).limit(1))).first()
        if exists:
            await db.execute(sa.update(table).values(**values))
            continue
        row = {
            c.name: _value(c)
            for c in table.columns
            if not c.nullable and c.server_default is None and c.default is None
        }
        if "id" in table.columns and isinstance(table.columns["id"].type, sa.Integer):
            row["id"] = 1
        await db.execute(sa.insert(table).values(**{**row, **values}))
    await db.flush()
    return marks


async def _everything(db: AsyncSession) -> str:
    """Every byte of text a whole-install export can carry."""
    admin, _ = await make_user(db, superadmin=True)
    document, _ = await build(
        db, admin, Options(detail="full", include_customer_notes=True, include_costs=True)
    )
    pdf = render_pdf(document)
    zipped = render_zip(document)
    import io
    import zipfile

    archive = zipfile.ZipFile(io.BytesIO(zipped))
    return "\n".join(
        [render_markdown(document), _pdf_text(pdf), pdf.decode("latin-1")]
        + [archive.read(n).decode() for n in archive.namelist()]
    )


@pytest.mark.asyncio
async def test_no_canary_in_any_export(db_session: AsyncSession) -> None:
    await seed(db_session)
    marks = await _plant(db_session)
    assert len(marks) > 60
    # The plant is real: a marker is stored where it was aimed.
    stored = (
        await db_session.execute(sa.text("SELECT credentials_encrypted FROM dhcp_server LIMIT 1"))
    ).scalar_one()
    assert bytes(stored).decode() in marks
    config = (await db_session.execute(sa.text("SELECT config FROM backup_target"))).scalar_one()
    assert any(m in json.dumps(config) for m in marks)

    text = await _everything(db_session)
    await db_session.rollback()
    # Positive control: the export is not empty.
    for expected in ("Headquarters", "10.20.1.0/24", "corp.example.com", "core-sw1"):
        assert expected in text, expected
    assert _MARK not in text, text[text.index(_MARK) - 80 : text.index(_MARK) + 40]


@pytest.mark.asyncio
async def test_a_collector_reading_a_secret_column_is_caught(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Negative control: point the DHCP server collector at its credential
    column and the search above finds the marker."""
    from app.models.dhcp import DHCPServer

    await seed(db_session)
    await _plant(db_session)
    real = collect._cols

    def leaking(model: type) -> list[Any]:
        columns = real(model)
        if model is not DHCPServer:
            return columns
        return [
            DHCPServer.credentials_encrypted.label("host") if c.key == "host" else c
            for c in columns
        ]

    monkeypatch.setattr(collect, "_cols", leaking)
    text = await _everything(db_session)
    await db_session.rollback()
    assert _MARK in text
