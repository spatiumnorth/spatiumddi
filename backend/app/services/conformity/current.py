"""The CURRENT conformity state: what the summary, the PDF, the lists of
results in the console and the Copilot's tools report (#2278, #6794).

``conformity_result`` is append-only history: every pass of a policy
writes one row per target it resolved, all stamped with the same
``evaluated_at``, and the engine stamps ``policy.last_evaluated_at``
with that same instant once the pass completes. So "the current state
of a policy" is exactly the rows of its most recent pass:

    result.policy_id   = policy.id
    result.evaluated_at = policy.last_evaluated_at

That one join is what retires a stale result. A target that was
deleted, or reclassified out of the policy's scope, is not resolved by
the next pass and so has no row in it — its old ``fail`` stops being
current the moment the pass after its removal lands, without any
cascade (``resource_id`` is a free string, so nothing could cascade)
and without re-deriving the policy's target filter in SQL. That filter
is resolved in exactly one place, the engine's ``_resolve_targets``,
which reads inherited classification; a second copy here would drift
from it, and a drifted copy decides what an auditor is shown.

The rejected alternative, "newest row per (policy, resource) across
all history", is what the readers did before: it can only ever add
targets, never retire one, and it reads the whole history to do it.

Two further properties fall out of the join:

* A pass that dies part-way never becomes current. The engine stamps
  ``last_evaluated_at`` only after its loop, so the rows a broken pass
  flushed carry an ``evaluated_at`` no policy points at, and the
  previous complete pass keeps reporting.
* The read is bounded by policies × current targets, not by history:
  ``ix_conformity_result_policy_evaluated (policy_id, evaluated_at)``
  is an equality lookup on both columns, one probe per enabled policy.

Disabled policies are excluded outright. Their last pass describes a
check nobody is running any more, so reporting it as current state is
the same defect as reporting a deleted target.

The ``DISTINCT ON (policy, resource)`` is defensive: a single pass
resolves each target once, so it only matters if two passes of one
policy ever stamped the same instant.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable
from datetime import datetime
from typing import Any

from sqlalchemy import Select, and_, case, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.conformity import ConformityPolicy, ConformityResult

# Fields that change WHAT a policy checks or which targets it covers.
# Editing one makes the last pass answer a different question, so every
# policy-update path (REST PATCH and the Copilot's update operation)
# goes through :func:`retire_pass_if_rescoped`.
SCOPE_FIELDS = frozenset({"target_kind", "target_filter", "check_kind", "check_args"})


def retire_pass_if_rescoped(policy: ConformityPolicy, changed: Iterable[str]) -> bool:
    """Clear ``policy.last_evaluated_at`` when ``changed`` touches a
    scope field. The summary and PDF then stop reporting that pass as
    current state, and the beat task sees the policy as due on its next
    tick. Returns whether it cleared."""
    if SCOPE_FIELDS.isdisjoint(changed):
        return False
    policy.last_evaluated_at = None
    return True


def _current(stmt: Select, *, framework: str | None) -> Select:
    """Restrict ``stmt`` (which selects from ``conformity_result``) to
    the latest pass of each enabled policy, one row per resource."""
    stmt = (
        stmt.join(
            ConformityPolicy,
            and_(
                ConformityPolicy.id == ConformityResult.policy_id,
                ConformityResult.evaluated_at == ConformityPolicy.last_evaluated_at,
            ),
        )
        .where(ConformityPolicy.enabled.is_(True))
        .distinct(
            ConformityResult.policy_id,
            ConformityResult.resource_kind,
            ConformityResult.resource_id,
        )
        .order_by(
            ConformityResult.policy_id,
            ConformityResult.resource_kind,
            ConformityResult.resource_id,
            ConformityResult.id,
        )
    )
    if framework is not None:
        stmt = stmt.where(ConformityPolicy.framework == framework)
    return stmt


async def current_results(
    db: AsyncSession, *, framework: str | None = None
) -> list[ConformityResult]:
    """Every current result row (see module docstring)."""
    rows = await db.execute(_current(select(ConformityResult), framework=framework))
    return list(rows.scalars().all())


async def current_results_page(
    db: AsyncSession,
    *,
    policy_id: uuid.UUID | None = None,
    resource_kind: str | None = None,
    resource_id: str | None = None,
    status: str | None = None,
    since: datetime | None = None,
    limit: int,
) -> tuple[list[ConformityResult], int]:
    """At most ``limit`` current results that match the filters, and how
    many match in all (#6794).

    The failures come first, then the warnings, the passes and what did
    not apply, so a list that is cut drops the rows nobody has to act on.
    The filters go on top of the current rows, never into the choice of
    them: the list counts what :func:`current_status_counts` counts.
    """
    current = _current(
        select(
            ConformityResult.id,
            ConformityResult.policy_id,
            ConformityResult.resource_kind,
            ConformityResult.resource_id,
            ConformityResult.resource_display,
            ConformityResult.status,
            ConformityResult.evaluated_at,
            case({"fail": 0, "warn": 1, "pass": 2}, value=ConformityResult.status, else_=3).label(
                "urgency"
            ),
        ),
        framework=None,
    ).subquery()
    matching = select(current, func.count().over().label("total"))
    if policy_id is not None:
        matching = matching.where(current.c.policy_id == policy_id)
    if resource_kind:
        matching = matching.where(current.c.resource_kind == resource_kind)
    if resource_id:
        matching = matching.where(current.c.resource_id == resource_id)
    if status:
        matching = matching.where(current.c.status == status)
    if since is not None:
        matching = matching.where(current.c.evaluated_at >= since)

    def in_order(c: Any) -> tuple[Any, ...]:
        return c.urgency, c.evaluated_at.desc(), c.resource_display, c.id

    # The page is cut on these narrow rows; the detail and the diagnostic
    # are read for what it keeps.
    page = matching.order_by(*in_order(current.c)).limit(limit).subquery()
    rows = (
        await db.execute(
            select(ConformityResult, page.c.total)
            .join(page, page.c.id == ConformityResult.id)
            .order_by(*in_order(page.c))
        )
    ).all()
    return [row for row, _ in rows], int(rows[0].total) if rows else 0


async def current_status_counts(
    db: AsyncSession, *, framework: str | None = None
) -> dict[str, dict[str, int]]:
    """``{framework: {status: count}}`` over the current results,
    aggregated in the database so no result row reaches Python."""
    latest = _current(
        select(ConformityResult.policy_id, ConformityResult.status),
        framework=framework,
    ).subquery()
    stmt = (
        select(
            ConformityPolicy.framework,
            latest.c.status,
            func.count().label("n"),
        )
        .join(ConformityPolicy, ConformityPolicy.id == latest.c.policy_id)
        .group_by(ConformityPolicy.framework, latest.c.status)
    )
    out: dict[str, dict[str, int]] = {}
    for fw, status, n in (await db.execute(stmt)).all():
        out.setdefault(fw, {})[status] = int(n)
    return out


__all__ = [
    "SCOPE_FIELDS",
    "current_results",
    "current_results_page",
    "current_status_counts",
    "retire_pass_if_rescoped",
]
