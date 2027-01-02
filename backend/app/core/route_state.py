"""Build every route's request state before the api serves (#5763).

FastAPI (0.165) builds an included router's routes, with their dependency
trees and parameter models, the first time a request's route match walks past
that router, and it does so on the event loop. This app has about 1,300
routes. On an appliance api pod the first request to a late route, such as
``GET /api/v1/settings/public``, spent 4 to 11 s in that match, and the pod
answered nothing else meanwhile, not even ``/health/live``. The pod had just
turned Ready, so the requests the Service sent it waited, and the web UI's
boot gate turned each 2 s wait into its "starting" page.

``fastapi.routing.iter_route_contexts`` (what FastAPI's OpenAPI generator
walks) builds and caches that same state on the routers the match reads, so
walking it once from the lifespan moves the work before the pod can be Ready.
"""

from __future__ import annotations

import time
from collections.abc import Sequence

import structlog
from starlette.routing import BaseRoute

logger = structlog.get_logger(__name__)


def build_route_state(routes: Sequence[BaseRoute]) -> int:
    """Build the request state of every route in ``routes``; return how many.

    Never raises: if FastAPI's internals change under it, the api still
    starts and only its first requests are slow, as before #5763. Returns 0
    then.
    """
    started = time.perf_counter()
    try:
        from fastapi.routing import iter_route_contexts  # noqa: PLC0415

        count = sum(1 for _ in iter_route_contexts(routes))
    except Exception as exc:  # noqa: BLE001 (a slow first request beats no api)
        logger.warning("route_state_build_failed", error=str(exc))
        return 0
    logger.info(
        "route_state_built",
        routes=count,
        seconds=round(time.perf_counter() - started, 2),
    )
    return count
