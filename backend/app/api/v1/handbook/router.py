"""The network handbook (#6031): an outline for the Generate tab, and the
document as PDF, Markdown, or a zip of Markdown files.

``read`` on ``handbook`` opens the routes; on top of that each chapter checks
its own reads (``services.handbook.access``). The routes are not declared
tenant-aware and do not honour a resource-bound API token, so both kinds of
caller are refused before a handler runs.
"""

from __future__ import annotations

import asyncio
import uuid
from datetime import UTC, datetime
from typing import Annotated, Literal

import structlog
from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from pydantic import BaseModel

from app.api.deps import DB, CurrentUser
from app.core.content_disposition import content_disposition, slugify_filename_part
from app.core.permissions import require_resource_permission
from app.core.responses import MarkdownResponse, PdfResponse, ZipResponse
from app.models.audit import AuditLog
from app.models.auth import User
from app.services.handbook.build import Options, build, chapter_pages, estimated_pages
from app.services.handbook.markdown import render_markdown, render_zip
from app.services.handbook.pdf import render_pdf

logger = structlog.get_logger(__name__)

router = APIRouter(dependencies=[Depends(require_resource_permission("handbook"))])

# A large handbook is seconds of CPU and tens of MB. Exports beyond this many
# wait their turn, so a row of clicks does not starve the other requests.
_EXPORT_SLOTS = asyncio.Semaphore(2)

ChapterKey = Literal["overview", "sites", "customers", "dns", "dhcp", "services"]


def _options(
    scope: Literal["all", "site", "customer"] = Query(default="all"),
    site_id: uuid.UUID | None = Query(default=None),
    customer_id: uuid.UUID | None = Query(default=None),
    include_child_sites: bool = Query(default=True),
    chapters: list[ChapterKey] | None = Query(
        default=None, description="Chapters to include; all of them when omitted."
    ),
    detail: Literal["auto", "summary", "full"] = Query(default="auto"),
    include_customer_notes: bool = Query(default=False),
    include_costs: bool = Query(default=False),
) -> Options:
    if scope == "site" and site_id is None:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "scope=site needs site_id")
    if scope == "customer" and customer_id is None:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY, "scope=customer needs customer_id"
        )
    return Options(
        scope=scope,
        site_id=site_id,
        customer_id=customer_id,
        include_child_sites=include_child_sites,
        chapters=None if chapters is None else tuple(chapters),
        detail=detail,
        include_customer_notes=include_customer_notes,
        include_costs=include_costs,
    )


HandbookOptions = Annotated[Options, Depends(_options)]


class OutlineChapter(BaseModel):
    key: str
    title: str
    state: str
    reason: str
    count_label: str
    omitted: list[str]
    #: Rough page count of this chapter; 0 when it is not printed.
    pages: int


class OutlineTotals(BaseModel):
    sites: int | None
    subnets: int | None
    addresses: int | None
    zones: int | None
    scopes: int | None
    servers: int | None
    devices: int | None


class Outline(BaseModel):
    title: str
    scope_label: str
    chapters: list[OutlineChapter]
    totals: OutlineTotals
    estimated_pages: int
    redacted: int


@router.get("/outline", response_model=Outline)
async def handbook_outline(db: DB, current_user: CurrentUser, options: HandbookOptions) -> Outline:
    """What a handbook with these options would hold: each chapter and why it
    is or is not in, the totals, and a page estimate. Writes nothing."""
    document, _ = await build(db, current_user, options)
    return Outline(
        title=document.title,
        scope_label=document.scope_label,
        chapters=[
            OutlineChapter(
                key=c.key,
                title=c.title,
                state=c.state,
                reason=c.reason,
                count_label=c.count_label,
                omitted=c.omitted,
                pages=chapter_pages(c),
            )
            for c in document.chapters
        ],
        totals=OutlineTotals(**document.totals),
        estimated_pages=estimated_pages(document),
        redacted=document.redacted,
    )


async def _export(
    db: DB,
    user: User,
    options: Options,
    extension: Literal["pdf", "md", "zip"],
    page_size: str = "letter",
) -> Response:
    async with _EXPORT_SLOTS:
        now = datetime.now(UTC)
        document, slug = await build(db, user, options, generated=now)
        if extension == "pdf":
            data = await asyncio.to_thread(render_pdf, document, page_size)
            media = "application/pdf"
        elif extension == "zip":
            data = await asyncio.to_thread(render_zip, document)
            media = "application/zip"
        else:
            data = (await asyncio.to_thread(render_markdown, document)).encode()
            media = "text/markdown; charset=utf-8"

    included = [c.key for c in document.chapters if c.printed]
    db.add(
        AuditLog(
            user_id=user.id,
            user_display_name=user.display_name,
            auth_source=user.auth_source,
            action="export",
            resource_type="handbook",
            resource_id="-",
            resource_display=document.scope_label[:500],
            new_value={
                "format": extension,
                "scope": options.scope,
                "site_id": str(options.site_id) if options.site_id else None,
                "customer_id": str(options.customer_id) if options.customer_id else None,
                "detail": options.detail,
                "chapters": included,
            },
            result="success",
        )
    )
    await db.commit()
    logger.info("handbook_export", format=extension, bytes=len(data), user=user.display_name)

    stem = slugify_filename_part(f"spatiumddi-handbook-{slug}")[:120]
    filename = f"{stem}-{now:%Y%m%d-%H%M%S}.{extension}"
    return Response(
        content=data,
        media_type=media,
        headers={"Content-Disposition": content_disposition(filename)},
    )


@router.get(
    "/export.pdf",
    response_class=PdfResponse,
    responses={200: {"description": "The handbook as a PDF"}},
)
async def export_handbook_pdf(
    db: DB,
    current_user: CurrentUser,
    options: HandbookOptions,
    page_size: Literal["letter", "a4"] = Query(default="letter"),
) -> Response:
    """The handbook as a printable PDF."""
    return await _export(db, current_user, options, "pdf", page_size)


@router.get(
    "/export.md",
    response_class=MarkdownResponse,
    responses={200: {"description": "The handbook as one Markdown file"}},
)
async def export_handbook_markdown(
    db: DB, current_user: CurrentUser, options: HandbookOptions
) -> Response:
    """The handbook as one Markdown file."""
    return await _export(db, current_user, options, "md")


@router.get(
    "/export.zip",
    response_class=ZipResponse,
    responses={200: {"description": "The handbook as Markdown files in a zip"}},
)
async def export_handbook_zip(
    db: DB, current_user: CurrentUser, options: HandbookOptions
) -> Response:
    """One Markdown file per chapter and per site, zipped."""
    return await _export(db, current_user, options, "zip")
