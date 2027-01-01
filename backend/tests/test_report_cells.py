"""One stored value cannot fail a whole PDF report or spreadsheet export.

A table cell cannot break across pages, so a value with enough line breaks
fitted no page; a sheet refuses most control characters outright. Rows stored
by older releases still hold such values.
"""

from __future__ import annotations

import io
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from openpyxl import load_workbook
from sqlalchemy import insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.audit import AuditLog
from app.models.ipam import IPAddress, IPBlock, IPSpace, Subnet
from app.services.audit_report import generate_change_report_pdf
from app.services.dns_io.spreadsheet import to_xlsx
from app.services.ipam_io.export import export_subtree
from app.services.ipam_io.pdf import generate_ipam_pdf

MANY_LINES = "nobody" + "\n." * 100


async def _subnet(db: AsyncSession, text: str) -> tuple[IPSpace, Subnet]:
    space = IPSpace(name=f"s-{uuid.uuid4().hex[:6]}", description="")
    db.add(space)
    await db.flush()
    block = IPBlock(space_id=space.id, network="10.0.0.0/8", name="b")
    db.add(block)
    await db.flush()
    subnet = Subnet(
        space_id=space.id,
        block_id=block.id,
        network="10.1.0.0/24",
        name="lan",
        status="active",
        custom_fields={"note": "a" + "\n" * 68 + "b\x0bc"},
    )
    db.add(subnet)
    await db.flush()
    db.add(IPAddress(subnet_id=subnet.id, address="10.1.0.5", status="allocated", description=text))
    await db.commit()
    return space, subnet


@pytest.mark.asyncio
async def test_change_report_renders_a_stored_row_with_many_lines(
    db_session: AsyncSession,
) -> None:
    # Past the model, as a row an older release stored.
    await db_session.execute(
        insert(AuditLog.__table__).values(
            id=uuid.uuid4(),
            user_display_name=MANY_LINES,
            auth_source="local",
            action=MANY_LINES[:50],
            resource_type=MANY_LINES[:100],
            resource_id="",
            resource_display=MANY_LINES,
            result="failure",
            row_hash="0" * 64,
        )
    )
    await db_session.commit()
    now = datetime.now(UTC)

    pdf = await generate_change_report_pdf(
        db_session, since=now - timedelta(days=1), until=now + timedelta(days=1)
    )

    assert pdf.startswith(b"%PDF")


@pytest.mark.asyncio
async def test_ipam_pdf_renders_a_custom_field_with_many_lines(db_session: AsyncSession) -> None:
    _space, subnet = await _subnet(db_session, MANY_LINES)

    pdf, _ = await generate_ipam_pdf(db_session, subnet_id=subnet.id)

    assert pdf.startswith(b"%PDF")


@pytest.mark.asyncio
async def test_ipam_xlsx_exports_a_control_character(db_session: AsyncSession) -> None:
    space, _subnet_row = await _subnet(db_session, "two\x0bwords\nand a line")

    data, _, _ = await export_subtree(
        db_session, space_id=space.id, format="xlsx", include_addresses=True
    )

    book = load_workbook(io.BytesIO(data))
    cells = [c.value for name in book.sheetnames for row in book[name] for c in row]
    assert "two words\nand a line" in cells
    assert any(isinstance(v, str) and v.endswith("b c") for v in cells)


def test_dns_records_sheet_takes_a_control_character() -> None:
    data = to_xlsx([{"name": "www", "type": "A", "value": "192.0.2.1", "comment": "a\x0bb\x01"}])

    sheet = load_workbook(io.BytesIO(data)).active
    assert "a b " in [c.value for c in sheet[2]]


def test_a_sheet_takes_the_two_characters_xml_does_not_have() -> None:
    data = to_xlsx(
        [{"name": "www", "type": "A", "value": "192.0.2.1", "comment": "a\ufffeb\uffff"}]
    )

    sheet = load_workbook(io.BytesIO(data)).active
    assert "a b " in [c.value for c in sheet[2]]
