"""Clone a conformity policy into an editable custom one (#5419).

Shared by ``POST /conformity/policies/{id}/clone`` and the Copilot's
``propose_clone_conformity_policy`` so both build the copy identically.
"""

from __future__ import annotations

from app.models.conformity import ConformityPolicy


def clone_policy_row(src: ConformityPolicy, name: str | None = None) -> ConformityPolicy:
    """Return an unsaved, non-builtin, disabled copy of ``src``."""
    return ConformityPolicy(
        name=name or f"Copy of {src.name}"[:255],
        description=src.description,
        framework=src.framework,
        reference=src.reference,
        severity=src.severity,
        target_kind=src.target_kind,
        target_filter=dict(src.target_filter or {}),
        check_kind=src.check_kind,
        check_args=dict(src.check_args or {}),
        enabled=False,
        eval_interval_hours=src.eval_interval_hours,
        fail_alert_rule_id=src.fail_alert_rule_id,
        is_builtin=False,
    )
