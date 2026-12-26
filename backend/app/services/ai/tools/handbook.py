"""Network handbook read tools for the Operator Copilot (#6031).

Both go through ``services.handbook.build``, the same call the REST exports
make, so the chat answer carries exactly the chapters the caller may read.
Neither honours a token bound to subnets or zones, nor a tenant user: the
handbook describes the whole install, so the registry refuses both.
"""

from __future__ import annotations

import uuid
from typing import Any, Literal

from fastapi import HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.auth import User
from app.services.ai.tools.base import register_tool
from app.services.handbook.build import Options, build, estimated_pages
from app.services.handbook.markdown import numbered, render_chapter

_MODULE = "reports.handbook"
_CATEGORY = "reports"
#: Characters of one chapter returned to the model.
_CHAPTER_CAP = 20_000


class _ScopeArgs(BaseModel):
    site_id: uuid.UUID | None = Field(
        default=None, description="Only this site (and its child sites)."
    )
    customer_id: uuid.UUID | None = Field(default=None, description="Only this customer.")
    detail: Literal["auto", "summary", "full"] = "auto"


def _options(args: _ScopeArgs, chapters: tuple[str, ...] | None = None) -> Options:
    return Options(
        scope="site" if args.site_id else "customer" if args.customer_id else "all",
        site_id=args.site_id,
        customer_id=args.customer_id,
        chapters=chapters,
        detail=args.detail,
    )


class FindHandbookOutlineArgs(_ScopeArgs):
    pass


@register_tool(
    name="find_handbook_outline",
    permission=("read", "handbook"),
    module=_MODULE,
    description=(
        "Outline of the network handbook: its chapters, whether each is "
        "included (or left out for lack of permission or because the feature "
        "is off), and the totals of sites, subnets, addresses in use, DNS "
        "zones, DHCP scopes, servers and devices. Use for 'describe this "
        "network' or before get_handbook_chapter."
    ),
    args_model=FindHandbookOutlineArgs,
    category=_CATEGORY,
    writes=False,
    default_enabled=True,
)
async def find_handbook_outline(
    db: AsyncSession, user: User, args: FindHandbookOutlineArgs
) -> dict[str, Any]:
    try:
        document, _ = await build(db, user, _options(args))
    except HTTPException as exc:
        return {"error": str(exc.detail)}
    return {
        "title": document.title,
        "scope": document.scope_label,
        "totals": document.totals,
        "estimated_pages": estimated_pages(document),
        "chapters": [
            {
                "key": c.key,
                "title": c.title,
                "state": c.state,
                "reason": c.reason,
                "count": c.count_label,
                "left_out": c.omitted,
            }
            for c in document.chapters
        ],
    }


class GetHandbookChapterArgs(_ScopeArgs):
    chapter: Literal["overview", "sites", "customers", "dns", "dhcp", "services"]


@register_tool(
    name="get_handbook_chapter",
    permission=("read", "handbook"),
    module=_MODULE,
    description=(
        "One chapter of the network handbook as Markdown: overview, sites, "
        "customers, dns, dhcp or services. Holds no secrets, records, leases "
        "or per-address data. A long chapter is cut off; narrow it with "
        "site_id or customer_id."
    ),
    args_model=GetHandbookChapterArgs,
    category=_CATEGORY,
    writes=False,
    default_enabled=True,
)
async def get_handbook_chapter(
    db: AsyncSession, user: User, args: GetHandbookChapterArgs
) -> dict[str, Any]:
    try:
        document, _ = await build(db, user, _options(args, (args.chapter,)))
    except HTTPException as exc:
        return {"error": str(exc.detail)}
    for heading, chapter in numbered(document):
        text = render_chapter(chapter, heading.split(". ", 1)[1])
        return {
            "chapter": chapter.key,
            "scope": document.scope_label,
            "left_out": chapter.omitted,
            "markdown": text[:_CHAPTER_CAP],
            "truncated": len(text) > _CHAPTER_CAP,
        }
    missing = next(c for c in document.chapters if c.key == args.chapter)
    return {"chapter": args.chapter, "state": missing.state, "reason": missing.reason}
