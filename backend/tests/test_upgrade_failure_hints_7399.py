"""#7399 — the advice on a failed rolling upgrade names what is there.

It is read after the run has ended, on an appliance: no Abort, no ``helm``,
and only log files that the product writes.
"""

from __future__ import annotations

import re

import pytest

from app.services.appliance import slot
from app.services.upgrades import alerts

_CATEGORIES = [v for k, v in vars(alerts).items() if k.startswith("CATEGORY_")]


@pytest.mark.parametrize("category", _CATEGORIES)
def test_no_hint_names_abort_or_the_helm_command(category: str) -> None:
    hint = alerts.operator_hint(category)
    assert not re.search(r"\babort\b", hint, re.IGNORECASE), hint
    assert "helm rollback" not in hint


def test_the_slot_write_hint_names_the_log_the_api_reads() -> None:
    hint = alerts.operator_hint(alerts.CATEGORY_SUPERVISOR_FAILED)
    assert re.findall(r"[\w-]+\.log", hint) == [slot._UPDATE_LOG.name]


def test_the_drain_hint_says_to_plan_a_fresh_run() -> None:
    assert "plan a fresh one" in alerts.operator_hint(alerts.CATEGORY_DRAIN_STUCK)


def test_the_chart_hint_names_the_job_k3s_runs() -> None:
    hint = alerts.operator_hint(alerts.CATEGORY_CHART_BUMP)
    assert "delete job helm-install-spatium-control" in hint
