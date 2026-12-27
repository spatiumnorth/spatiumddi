"""#6514: a node that is promoted and says nothing gets a reason on its row.

The reason of a join comes from the node. One that is switched off, or whose k3s does
not run, sends none, and its row read ``joining`` with nothing beside it for as long as
that lasted.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from app.api.v1.appliance import supervisor as sup
from app.models.appliance import (
    CLUSTER_JOIN_STATE_FAILED,
    CLUSTER_JOIN_STATE_JOINING,
    CLUSTER_JOIN_STATE_LEFT,
    CLUSTER_JOIN_STATE_READY,
    Appliance,
)


def _row(
    *,
    state: str | None = CLUSTER_JOIN_STATE_JOINING,
    reason: str | None = None,
    seen: float | None = 12,
    promoted: float | None = 11,
) -> Appliance:
    """A row whose node was last heard from, and promoted, so many minutes ago."""
    now = datetime.now(UTC)

    def ago(minutes: float | None) -> datetime | None:
        return None if minutes is None else now - timedelta(minutes=minutes, seconds=5)

    return Appliance(
        cluster_join_state=state,
        cluster_join_reason=reason,
        cluster_join_state_at=ago(promoted),
        last_seen_at=ago(seen),
    )


def test_a_silent_joining_node_is_said_to_be_silent() -> None:
    row = _row()
    said = sup._join_reason(row)
    assert said is not None
    assert "no heartbeat from this node for 12 minutes" in said
    # Read side only: the column stays the node's own word.
    assert row.cluster_join_reason is None


def test_a_row_without_the_time_of_its_promote_is_judged_by_its_heartbeat() -> None:
    assert sup._join_reason(_row(promoted=None)) is not None


@pytest.mark.parametrize(
    "seen, promoted",
    [
        # A join stops the node's supervisor for a few minutes.
        (3, 4),
        # Promoted just now, while the node was off: give it the time to join.
        (60, 1),
        # It reports, and the join takes long: the node will say why.
        (0.2, 30),
        (None, 30),
    ],
)
def test_nothing_is_claimed_while_the_join_may_be_running(
    seen: float | None, promoted: float
) -> None:
    assert sup._join_reason(_row(seen=seen, promoted=promoted)) is None


@pytest.mark.parametrize(
    "state", [CLUSTER_JOIN_STATE_READY, CLUSTER_JOIN_STATE_LEFT, CLUSTER_JOIN_STATE_FAILED, None]
)
def test_only_a_joining_row_gets_it(state: str | None) -> None:
    assert sup._join_reason(_row(state=state)) is None


def test_the_nodes_own_reason_wins() -> None:
    assert sup._join_reason(_row(reason="https://192.0.2.1:6443")) == "https://192.0.2.1:6443"
