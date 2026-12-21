"""Top-N report endpoints (issue #47).

Each endpoint returns at most :data:`TOP_N` rows, ranked, with a
``generated_at`` server clock so the front end can render a
"fresh as of …" hint. The aggregation lives in module-level
``compute_*`` helpers so the matching Operator-Copilot MCP tools
(``app.services.ai.tools.reports``) can reuse the exact same query
without going through the HTTP layer.

Permission gates (CLAUDE.md non-negotiable #3) are per-endpoint, keyed
to the dominant resource type each report draws from:

* top-subnets       → ``read`` on ``subnet``
* top-owners        → ``read`` on ``customer`` (the payload IS the
  customer roster — customer_id + customer_name for the top owners —
  so it must gate on the same resource type the canonical customers
  surface does, not on the ``ip_address`` rows we happen to count)
* top-modified      → ``read`` on ``audit_log``
* top-dns-clients   → ``read`` on ``server``, the grant the DNS query log
  in the Logs router takes. It ranks every server's clients, so a grant
  on one ``dns_group`` is not enough (#3130)
"""

from __future__ import annotations

from datetime import UTC, datetime

from fastapi import APIRouter, Depends

from app.api.deps import DB
from app.core.permissions import require_permission
from app.services.reports_topn import (  # noqa: F401  (re-exported for callers/tests)
    MODIFIED_WINDOW_DAYS,
    TOP_N,
    UNOWNED_LABEL,
    TopDNSClientRow,
    TopDNSClientsReport,
    TopModifiedResourceRow,
    TopModifiedResourcesReport,
    TopOwnerRow,
    TopOwnersReport,
    TopSubnetRow,
    TopSubnetsReport,
    compute_top_dns_clients,
    compute_top_modified_resources,
    compute_top_owners,
    compute_top_subnets,
)

router = APIRouter()


# ── Routes ──────────────────────────────────────────────────────────


@router.get(
    "/top-subnets-by-utilization",
    response_model=TopSubnetsReport,
    dependencies=[Depends(require_permission("read", "subnet"))],
)
async def top_subnets_by_utilization(db: DB) -> TopSubnetsReport:
    """Top 10 subnets by utilization percentage."""
    return TopSubnetsReport(
        generated_at=datetime.now(UTC),
        rows=await compute_top_subnets(db),
    )


@router.get(
    "/top-owners-by-ip-count",
    response_model=TopOwnersReport,
    dependencies=[Depends(require_permission("read", "customer"))],
)
async def top_owners_by_ip_count(db: DB) -> TopOwnersReport:
    """Top 10 owners (Customers) by allocated-IP count, with an
    "Unowned" bucket for IPs whose subnet has no customer."""
    return TopOwnersReport(
        generated_at=datetime.now(UTC),
        rows=await compute_top_owners(db),
    )


@router.get(
    "/top-modified-resources",
    response_model=TopModifiedResourcesReport,
    dependencies=[Depends(require_permission("read", "audit_log"))],
)
async def top_modified_resources(db: DB) -> TopModifiedResourcesReport:
    """Top 10 most-modified resources over the trailing 7 days."""
    return TopModifiedResourcesReport(
        generated_at=datetime.now(UTC),
        window_days=MODIFIED_WINDOW_DAYS,
        rows=await compute_top_modified_resources(db),
    )


@router.get(
    "/top-dns-clients",
    response_model=TopDNSClientsReport,
    dependencies=[Depends(require_permission("read", "server"))],
)
async def top_dns_clients(db: DB) -> TopDNSClientsReport:
    """Top 10 noisiest DNS query-log clients (24 h retention window)."""
    return TopDNSClientsReport(
        generated_at=datetime.now(UTC),
        rows=await compute_top_dns_clients(db),
    )
