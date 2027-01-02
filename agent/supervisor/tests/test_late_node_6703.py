"""#6703: a replaced box got into the cluster once more, and its Kubernetes node stayed.

The seed deletes the Node of a replaced box and has its etcd member removed. When k3s
starts on that box right after that, it can join again by itself, before the seed's
firewall closes to it. The seed had the new member removed as well, but k3s does not
delete a Node when its member goes: it stayed in the list, NotReady, and the Cluster page,
CoreDNS and the claims of Redis went on counting a box that had left.

What must hold: such a Node goes too, whenever it registers; one that belongs to a box
that was promoted again never does.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from spatium_supervisor import etcd_evict as ee
from spatium_supervisor import heartbeat as hb
from spatium_supervisor import k8s_api

from .test_heartbeat_node_loss_3020 import seed  # noqa: F401  (a fixture)

SEED, BOX, NODE = "ddipg-seed", "Ddipg-Member-2", "ddipg-member-2"


class Cluster:
    """What Kubernetes and etcd list, and the root runner that removes members."""

    def __init__(self, path: Path) -> None:
        self.t = 1000.0
        self.nodes = [SEED, NODE]
        self.members = [SEED, BOX]
        self.answers = True  # the runner does
        self.says = ""  # instead of removing a member
        self.fails = ""
        self.deleted: list[str] = []
        self.going: list[str] = []
        self.reads = 0
        runner = path / "spatium-etcd-evict"
        runner.write_text("#!/usr/bin/env python3\n")
        self.evictions = ee.EtcdEvictions(
            request_file=path / "etcd-evict-pending",
            state_file=path / "etcd-evict.state",
            runner=runner,
            clock=lambda: self.t,
            sleep=self.sleep,
        )

    def sleep(self, seconds: float) -> None:
        self.t += seconds
        if self.answers:
            self.run()

    def run(self) -> None:
        """The host's runner, on the request that is out."""
        request = self.evictions.request_file
        if not request.exists():
            return
        _, line, *rows = request.read_text().splitlines()
        request.unlink()
        out = [line]
        for name in (row.split("\t")[1] for row in rows):
            state = "removed" if name in self.members else "absent"
            if state == "removed" and self.says:
                state = self.says
            elif state == "removed":
                self.members.remove(name)
            out.append(f"{name}\t{state}\t")
        self.evictions.state_file.write_text("\n".join(out) + "\n")

    def gets_in(self) -> None:
        """k3s on the box: its member first, and a while later its Node."""
        self.members.append(BOX)
        self.nodes.append(NODE)

    def request(self, method: str, path: str, **_: object) -> tuple[int, bytes]:
        if self.fails and self.fails == f"{method} {path}":
            return 500, b"etcdserver: request timed out"
        name = path.removeprefix("/api/v1/nodes").strip("/")
        if method == "GET" and path == "/api/v1/nodes":
            self.reads += 1
            # k3s holds a Node for a moment after its DELETE, so it is still listed.
            items = [{"metadata": {"name": node}} for node in [*self.nodes, *self.going]]
            return 200, json.dumps({"items": items}).encode()
        if method == "DELETE" and name in self.nodes + self.going:
            if name in self.nodes:
                self.nodes.remove(name)
                self.going.append(name)
            self.deleted.append(name)
            return 200, b"{}"
        return 404, b"{}"


@pytest.fixture
def cluster(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, seed) -> Cluster:  # noqa: F811
    """The seed with a box that was just replaced: its row has settled, and the seed goes
    on looking for a member of its name."""
    cluster = Cluster(tmp_path)
    monkeypatch.setattr(k8s_api, "_request", cluster.request)
    monkeypatch.setattr(hb, "_etcd_evictions", cluster.evictions)
    freed: dict[str, list] = {"redis": [], "database": [], "mirror": []}
    monkeypatch.setattr(hb, "_reclaim_stranded_redis", lambda now, log: freed["redis"].extend(now))

    def database(**asked: object) -> k8s_api.PostgresReclaim:
        freed["database"].extend(asked["evicted_nodes"])  # type: ignore[call-overload]
        return k8s_api.PostgresReclaim()

    monkeypatch.setattr(k8s_api, "reclaim_stranded_postgres_storage", database)
    monkeypatch.setattr(
        k8s_api,
        "reclaim_stranded_mirror_storage",
        lambda name: (freed["mirror"].append(name), ({}, None))[1],
    )
    cluster.freed = freed  # type: ignore[attr-defined]

    def tick(**answer: object) -> None:
        cluster.t += 30
        cluster.going.clear()
        seed.answer.update({"evict_node_names": [], "join_node_names": [], **answer})
        assert seed.tick() is True

    cluster.tick = tick  # type: ignore[attr-defined]
    tick(evict_node_names=[BOX])
    assert (cluster.nodes, cluster.members) == ([SEED], [SEED])
    assert cluster.deleted == [NODE] and set(cluster.evictions.watch) == {BOX}
    cluster.deleted.clear()
    for names in freed.values():
        assert names == [BOX]
        names.clear()
    return cluster


def test_the_node_goes_with_the_member(cluster) -> None:
    cluster.tick()
    cluster.gets_in()
    cluster.tick()
    assert (cluster.nodes, cluster.members) == ([SEED], [SEED])
    assert cluster.deleted == [NODE]
    # What was tied to it is freed as after the first time.
    assert cluster.freed == {"redis": [NODE], "database": [NODE], "mirror": [NODE]}
    cluster.tick()
    assert cluster.deleted == [NODE] and cluster.nodes == [SEED]


def test_the_node_registers_after_the_member_was_removed(cluster) -> None:
    cluster.members.append(BOX)
    cluster.tick()
    assert cluster.members == [SEED] and cluster.deleted == []
    cluster.nodes.append(NODE)
    cluster.tick()
    assert cluster.nodes == [SEED] and cluster.deleted == [NODE]


def test_also_when_the_member_came_at_the_very_end(cluster) -> None:
    """Its Node is up to half a minute behind, and the name was off the list by then."""
    cluster.t += ee.WATCH_S - 40
    cluster.members.append(BOX)
    cluster.tick()
    assert cluster.members == [SEED]
    cluster.nodes.append(NODE)
    cluster.tick()
    assert cluster.nodes == [SEED]


def test_a_box_that_was_promoted_again_keeps_its_node(cluster) -> None:
    cluster.tick()
    cluster.gets_in()
    for _ in range(12):
        cluster.tick(join_node_names=[BOX])
    # And once the join has settled.
    for _ in range(12):
        cluster.tick()
    assert cluster.nodes == [SEED, NODE] and cluster.members == [SEED, BOX]
    assert cluster.deleted == []


def test_an_older_answer_deletes_nothing(cluster) -> None:
    """It was given before the box was promoted. The seed works on an answer of the control
    plane that can be older than that too, so it does not know that the box is wanted."""
    cluster.answers = False
    cluster.tick()
    cluster.run()  # and now it says that etcd has no such member
    cluster.gets_in()
    cluster.tick()
    assert cluster.nodes == [SEED, NODE] and cluster.deleted == []


@pytest.mark.parametrize("says", ["present", "error"])
def test_not_while_etcd_still_has_it(cluster, says: str) -> None:
    """As for the first eviction: it is over once etcd agrees."""
    cluster.says = says
    cluster.gets_in()
    cluster.tick()
    assert cluster.deleted == [] and cluster.nodes == [SEED, NODE]
    cluster.says = ""
    cluster.tick()
    assert cluster.nodes == [SEED] and cluster.members == [SEED]


@pytest.mark.parametrize("request_", ["GET /api/v1/nodes", f"DELETE /api/v1/nodes/{NODE}"])
def test_a_failed_request_is_tried_again(cluster, request_: str) -> None:
    cluster.gets_in()
    cluster.fails = request_
    cluster.tick()
    assert cluster.nodes == [SEED, NODE] and cluster.freed["redis"] == []
    cluster.fails = ""
    cluster.tick()
    assert cluster.nodes == [SEED] and cluster.freed["redis"] == [NODE]


def test_five_minutes_as_for_the_member(cluster) -> None:
    """A box of the same name takes longer than that to be installed and promoted."""
    for _ in range(int(ee.WATCH_S / 30) + 1):
        cluster.tick()
    assert cluster.evictions.watch == {}
    cluster.reads = 0
    cluster.gets_in()
    cluster.tick()
    assert cluster.nodes == [SEED, NODE] and cluster.reads == 0


def test_other_nodes_are_left_alone(cluster) -> None:
    cluster.nodes += ["ddipg-member-1", "ddipg-member-20"]
    cluster.gets_in()
    cluster.tick()
    assert cluster.nodes == [SEED, "ddipg-member-1", "ddipg-member-20"]
