"""Top-N reports surface (issue #47).

Four read-only aggregation endpoints, each ranking existing entity
tables into the "what are my biggest / busiest / most-touched things?"
shape operators of comparable tools (NetBox, phpIPAM, Infoblox) expect.

The four reads are derived server-side from tables that already exist;
only scheduled delivery (below) has a model. The feature module ``reports.top_n`` gates the
whole router (default-enabled, no seed row needed).

Routes:

* ``GET /reports/top-subnets-by-utilization`` — subnets ranked by
  ``utilization_percent``.
* ``GET /reports/top-owners-by-ip-count`` — Customers ranked by the
  count of IPs in their subnets (plus an "Unowned" bucket).
* ``GET /reports/top-modified-resources`` — audit-log rows grouped by
  resource over the trailing 7 days.
* ``GET /reports/top-dns-clients`` — DNS query-log clients ranked by
  query volume.
* ``/reports/schedules`` — scheduled email delivery of those reports
  (issue #4494); see ``schedules.py``. Unlike the four reads above it
  has a table (``report_schedule``).
"""

from fastapi import APIRouter

from app.api.v1.reports.router import router as reports_inner_router
from app.api.v1.reports.schedules import router as schedules_router

router = APIRouter()
router.include_router(reports_inner_router)
router.include_router(schedules_router)

__all__ = ["router"]
