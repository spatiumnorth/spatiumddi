"""Daily refresh of the content-filtering services catalog (#3298).

A no-op until an operator has enabled the feed (``dns_content_filter_catalog
.enabled``, default off): the outbound fetch is opt-in, see docs/PRIVACY.md.
A fetch that fails leaves the cached catalog and every materialised entry in
place and records the error where the Blocklists page shows it.
"""

from __future__ import annotations

import asyncio
from typing import Any

import structlog
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.celery_app import celery_app
from app.config import settings
from app.core.agent_wake import dns_group_channel, publish_wake
from app.db import task_connect_args
from app.services.dns.content_filter import refresh_catalog
from app.tasks._system_audit import add_system_audit
from app.tasks.module_gate import module_gated

logger = structlog.get_logger(__name__)


async def _refresh_async() -> dict[str, Any]:
    engine = create_async_engine(
        settings.database_url, future=True, connect_args=task_connect_args()
    )
    factory = async_sessionmaker(engine, expire_on_commit=False)
    try:
        async with factory() as db:
            out = await refresh_catalog(db)
            if out.lists_changed:
                add_system_audit(
                    db,
                    action="dns-content-filter-refresh",
                    resource_type="dns_content_filter",
                    resource_id="catalog",
                    resource_display="Content-filter services",
                    new_value={
                        "service_count": out.service_count,
                        "lists_changed": out.lists_changed,
                    },
                )
                await db.commit()
    finally:
        await engine.dispose()
    for gid in out.group_ids:
        await publish_wake(dns_group_channel(str(gid)))
    return {"status": out.status, "lists_changed": out.lists_changed}


@celery_app.task(name="app.tasks.content_filter_refresh.refresh_content_filter_catalog", bind=True)
@module_gated("dns.content_filtering")
def refresh_content_filter_catalog(self: Any) -> dict[str, Any]:  # noqa: ARG001
    """Beat-fired: re-fetch the services feed and re-sync the lists using it."""
    return asyncio.run(_refresh_async())
