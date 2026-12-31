"""#6736: the Job that made a lost copy cannot be deleted for a while when a node is
replaced.

CloudNativePG takes a finished Job for its next copy of the same number and starts that
one on an empty volume. So the claim of the lost copy must not go before the Job has: the
operator makes the next copy, with that number, once there is no claim.

The first version of this step (#6534) deleted the claim whatever became of the Job. Since
#6609 the claims of a copy that the database still wants keep the place of the next one,
and nothing of the copy is touched before its Jobs are gone. The model is the one of #6609.
"""

from __future__ import annotations

import pytest

from .test_postgres_lost_copy_6562 import JOBS, NODES, NS, _name
from .test_postgres_second_copy_6609 import (  # noqa: F401
    KEPT,
    NEW,
    Cluster,
    world,  # a fixture
)

LOST = 3
LIVE = [node for copy, node in NODES.items() if copy != LOST]


def _claim(world: Cluster) -> dict:  # noqa: F811
    return world.claims()[LOST]["metadata"]


@pytest.mark.parametrize(
    "refused", [f"GET {JOBS}", f"DELETE {JOBS}/{_name(LOST)}-join"], ids=["list", "delete"]
)
@pytest.mark.parametrize("new_node", ["comes later", "is there"])
def test_the_claim_stays_until_the_job_is_gone(
    world: Cluster, refused: str, new_node: str  # noqa: F811
) -> None:
    world.job(LOST, finished=True)
    world.lose(NODES[LOST])
    before = _claim(world)["uid"], dict(world.notes(LOST))
    if new_node == "is there":
        world.arrives(NEW)
    world.fails = refused
    world.heartbeat(NODES[LOST])
    world.run(180)
    # Neither it nor the pod that waits is touched, so no other copy is made.
    assert (_claim(world)["uid"], world.notes(LOST)) == before
    assert world.jobs().keys() == {LOST} and f"{NS}/pods/{_name(LOST)}" in world.objects
    assert world.writes == [] and world.owed == {NODES[LOST]}
    assert sorted(world.on()) == sorted(LIVE)

    world.fails = ""
    world.run(30)
    assert not world.jobs()
    if new_node == "comes later":
        world.run(120)
        assert _claim(world)["uid"] == before[0] and world.notes(LOST) == KEPT
        world.arrives(NEW)
    world.run(180)
    assert world.whole(NEW, *LIVE) and world.owed == set()
