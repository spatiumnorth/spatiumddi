"""Compliance / change-report PDF (#48).

An auditor-facing PDF rollup of every ``audit_log`` mutation in a date
range, grouped by user / resource type / action, with a SHA-256
tamper-evidence trailer over the included rows. Mirrors the
``services/conformity/pdf.py`` reportlab pattern: async DB queries, then a
synchronous render THIS MODULE already runs in ``asyncio.to_thread``. Await
the function; do not wrap the call in ``to_thread`` as well, which would
hand a worker thread an async function and yield an un-awaited coroutine
instead of PDF bytes.
"""

from __future__ import annotations

import asyncio
import hashlib
import io
from datetime import UTC, datetime
from typing import Any

from reportlab.lib import colors
from reportlab.lib.pagesizes import LETTER
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.line_text import clip, one_line
from app.models.audit import AuditLog

# Hard cap on detail rows in a single report so a huge range can't blow up
# memory / the PDF. The summary counts are computed over the full range; the
# detail table is the most-recent ``_DETAIL_CAP`` rows, with a note when the
# range exceeds it.
_DETAIL_CAP = 2000


def _cell(value: str | None, limit: int) -> str:
    """Row text as one bounded table cell. A cell cannot break across pages,
    so a value with enough line breaks fitted none and failed the whole report
    (rows stored by older releases still hold them)."""
    return clip(one_line(value or ""), limit) or "—"


def _grid(header: list[str], rows: list[list[str]], col_widths: list[float]) -> Table:
    t = Table([header, *rows], colWidths=col_widths, repeatRows=1)
    t.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1f2937")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f3f4f6")]),
                ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#d1d5db")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("TOPPADDING", (0, 0), (-1, -1), 2),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
            ]
        )
    )
    return t


def _rows_hash(rows: list[AuditLog]) -> str:
    """SHA-256 over each row's tamper-evidence ``row_hash`` (issue #73's audit
    chain) so the trailer is itself tamper-evident — falls back to the row id
    only for rows predating the chain."""
    digest = hashlib.sha256()
    for r in rows:
        digest.update((getattr(r, "row_hash", "") or str(r.id)).encode("utf-8"))
        digest.update(b"\x00")
    return digest.hexdigest()


async def generate_change_report_pdf(
    db: AsyncSession,
    *,
    since: datetime,
    until: datetime,
    title: str | None = None,
) -> bytes:
    """Render the audit-log change report for ``[since, until]`` as a PDF.

    Summary counts (by user / resource type / action) are computed over the
    whole range; the detail table lists the most-recent ``_DETAIL_CAP`` rows.
    """
    base = select(AuditLog).where(AuditLog.timestamp >= since).where(AuditLog.timestamp <= until)
    total = (await db.execute(select(func.count()).select_from(base.subquery()))).scalar_one()
    rows = list(
        (await db.execute(base.order_by(AuditLog.timestamp.desc()).limit(_DETAIL_CAP)))
        .scalars()
        .all()
    )

    # Summary counters over the FULL range (group-by in the DB so a huge
    # range doesn't have to be materialised for the rollup).
    async def _counts(col: Any) -> list[tuple[str, int]]:
        stmt = (
            select(col, func.count())
            .where(AuditLog.timestamp >= since)
            .where(AuditLog.timestamp <= until)
            .group_by(col)
            .order_by(func.count().desc())
        )
        return [
            (str(v if v is not None else "—"), int(n)) for v, n in (await db.execute(stmt)).all()
        ]

    by_user = await _counts(AuditLog.user_display_name)
    by_type = await _counts(AuditLog.resource_type)
    by_action = await _counts(AuditLog.action)

    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=LETTER,
        leftMargin=0.75 * inch,
        rightMargin=0.75 * inch,
        topMargin=0.75 * inch,
        bottomMargin=0.75 * inch,
        title=title or "SpatiumDDI change report",
    )
    styles = getSampleStyleSheet()
    h1, h2, body = styles["Heading1"], styles["Heading2"], styles["BodyText"]
    small = ParagraphStyle("small", parent=body, fontSize=8, leading=10)
    now = datetime.now(UTC)

    story: list = [
        Paragraph(title or "SpatiumDDI change report", h1),
        Paragraph(
            f"Generated {now.isoformat()} UTC · range "
            f"{since.isoformat()} → {until.isoformat()} · {total} audit events",
            small,
        ),
        Spacer(1, 0.2 * inch),
    ]

    if total == 0:
        story.append(
            Paragraph(
                "No audit-log mutations recorded in this range.",
                body,
            )
        )
        # reportlab's render pass is synchronous CPU work; on the single-
        # worker uvicorn loop it stalls every request AND the kubelet's
        # 1s-budget probes, so it runs on a worker thread.
        await asyncio.to_thread(doc.build, story)
        return buf.getvalue()

    def _section(heading: str, label: str, counts: list[tuple[str, int]]) -> None:
        story.append(Paragraph(heading, h2))
        story.append(
            _grid(
                [label, "Events"],
                [[_cell(k, 80), str(n)] for k, n in counts],
                [4.5 * inch, 1.5 * inch],
            )
        )
        story.append(Spacer(1, 0.18 * inch))

    _section("By user", "User", by_user)
    _section("By resource type", "Resource type", by_type)
    _section("By action", "Action", by_action)

    story.append(Paragraph("Detail", h2))
    if total > len(rows):
        story.append(
            Paragraph(
                f"Showing the most recent {len(rows)} of {total} events "
                f"(detail capped at {_DETAIL_CAP}; narrow the range for the rest).",
                small,
            )
        )
    detail_rows = [
        [
            r.timestamp.strftime("%Y-%m-%d %H:%M:%S") if r.timestamp else "—",
            _cell(r.user_display_name, 24),
            _cell(r.action, 28),
            _cell(r.resource_type, 18),
            _cell(r.resource_display, 28),
            _cell(r.result, 10),
        ]
        for r in rows
    ]
    story.append(
        _grid(
            ["Time (UTC)", "User", "Action", "Type", "Resource", "Result"],
            detail_rows,
            [1.15 * inch, 1.1 * inch, 1.4 * inch, 0.9 * inch, 1.4 * inch, 0.65 * inch],
        )
    )

    story.append(Spacer(1, 0.18 * inch))
    story.append(
        Paragraph(
            f"Integrity (SHA-256 over {len(rows)} detail rows): {_rows_hash(rows)}",
            small,
        )
    )
    # reportlab's render pass is synchronous CPU work; on the single-
    # worker uvicorn loop it stalls every request AND the kubelet's
    # 1s-budget probes, so it runs on a worker thread.
    await asyncio.to_thread(doc.build, story)
    return buf.getvalue()
