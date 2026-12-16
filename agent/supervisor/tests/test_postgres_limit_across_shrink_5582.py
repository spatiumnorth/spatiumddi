"""#5582 — a demote does not lower Postgres' memory limit.

The limit holds the connections ``cp_size`` nodes can open (#2156), so it fell
with the node count: on an 8 GiB seed from 2634Mi to 1474Mi when a three-node
control plane was demoted to one. Nothing needs the memory back (a limit is a
ceiling, not a reservation), but CloudNativePG restarts an instance to change
it, and after a demote to one there is only one instance to restart: the
database, and with it every sign-in, went away for the length of the restart.

So a render for fewer nodes keeps the limit (and ``max_connections``, which
moves with it from five nodes up) that is live in the HelmChartConfig, as long
as the two are exactly what this release sizes for a larger control plane on
the same RAM. Anything else is written as before: a RAM change (#1585), a
release with other arithmetic, a value somebody put there by hand.
"""

from __future__ import annotations

import json

import pytest
import yaml

from spatium_supervisor import k8s_api

# MemTotal of the 8 GiB seed the demote was measured on: 1474Mi at one node,
# 2634Mi at three.
_SEED_MIB = 7944


class _Kube:
    """A kubeapi stand-in that keeps the spatium-control HelmChartConfig and
    counts the writes to it."""

    def __init__(self, config: dict | None = None) -> None:
        self.config = None if config is None else yaml.safe_dump(config)
        self.writes = 0

    def __call__(self, method, path, body=None, content_type=None):
        if "/helmchartconfigs" in path:
            if method == "GET":
                if self.config is None:
                    return 404, b""
                return 200, json.dumps({"spec": {"valuesContent": self.config}}).encode()
            self.config = json.loads(body)["spec"]["valuesContent"]
            self.writes += 1
            return (201 if method == "POST" else 200), b"{}"
        if "/helmcharts/" in path:
            return 200, json.dumps({"spec": {"valuesContent": ""}}).encode()
        return 404, b""

    @property
    def doc(self) -> dict:
        return yaml.safe_load(self.config or "") or {}

    @property
    def postgres(self) -> dict:
        """What the chart renders into the Cluster from these values and what
        moves with the node count: everything but the instance count."""
        pg = json.loads(json.dumps(self.doc["postgresql"]))
        pg["cnpg"].pop("instances")
        return pg


def _apply(kube: _Kube, cp_size: int, mem_mib: int = _SEED_MIB, cpu_count: int = 4) -> bool:
    changed, err = k8s_api.apply_control_plane_overrides(
        cp_size, "", mem_total_mib=mem_mib, cpu_count=cpu_count
    )
    assert err is None
    return changed


@pytest.fixture
def kube(monkeypatch) -> _Kube:
    fake = _Kube()
    monkeypatch.setattr(k8s_api, "_request", fake)
    return fake


def _limit(kube: _Kube) -> str:
    return kube.postgres["resources"]["limits"]["memory"]


def test_the_sizing_itself_still_follows_the_node_count() -> None:
    """The measured seed: the number a fresh render writes is unchanged."""
    assert k8s_api.control_plane_sizing(_SEED_MIB, 1)["postgres"] == 1474
    assert k8s_api.control_plane_sizing(_SEED_MIB, 3)["postgres"] == 2634


def test_a_demote_to_one_node_changes_nothing_postgres_restarts_for(kube) -> None:
    _apply(kube, 3)
    three = kube.postgres
    assert _limit(kube) == "2634Mi"

    assert _apply(kube, 1) is True  # the replicas did change
    assert kube.doc["api"]["replicas"] == 1
    assert kube.doc["postgresql"]["cnpg"]["instances"] == 1
    assert kube.postgres == three


def test_the_next_heartbeat_after_the_demote_writes_nothing(kube) -> None:
    _apply(kube, 3)
    _apply(kube, 1)
    writes = kube.writes

    for _ in range(3):
        assert _apply(kube, 1) is False
    assert kube.writes == writes


def test_promoting_again_costs_postgres_no_restart_either(kube) -> None:
    _apply(kube, 3)
    _apply(kube, 1)
    one = kube.postgres

    _apply(kube, 3)
    assert kube.postgres == one


def test_a_control_plane_that_was_never_larger_is_sized_as_before(kube) -> None:
    _apply(kube, 1)
    assert _limit(kube) == "1474Mi"
    assert kube.postgres["cnpg"]["parameters"]["max_connections"] == "200"


def test_a_promote_still_raises_the_limit(kube) -> None:
    _apply(kube, 1)
    _apply(kube, 3)
    assert _limit(kube) == "2634Mi"
    _apply(kube, 5)
    five = k8s_api.control_plane_sizing(_SEED_MIB, 5)
    assert five["postgres"] > 2634
    assert _limit(kube) == f"{five['postgres']}Mi"


@pytest.mark.parametrize("sizes", [(9, 7), (9, 5, 3, 1), (7, 3), (5, 3, 1), (3, 1)])
@pytest.mark.parametrize("mem_mib", [_SEED_MIB, 11965, 16384, 32768])
def test_every_step_down_keeps_the_live_limit_and_connections(
    kube, sizes: tuple[int, ...], mem_mib: int
) -> None:
    """``max_connections`` is a restart of its own and passes the appliance's
    floor of 200 from five nodes, so it is kept with the limit."""
    _apply(kube, sizes[0], mem_mib)
    largest = kube.postgres
    for size in sizes[1:]:
        _apply(kube, size, mem_mib)
        assert kube.postgres == largest
        # And it holds what the smaller control plane can open.
        need = k8s_api.control_plane_sizing(mem_mib, size)
        assert int(_limit(kube)[:-2]) >= need["postgres"]
        params = kube.postgres["cnpg"]["parameters"]
        assert int(params["max_connections"]) >= need["postgres_connections"]


def test_a_promote_to_fewer_nodes_than_before_keeps_the_larger_limit(kube) -> None:
    """5 → 1 → 3: the limit for five nodes already holds three."""
    _apply(kube, 5)
    five = kube.postgres
    _apply(kube, 1)
    _apply(kube, 3)
    assert kube.postgres == five


@pytest.mark.parametrize("mem_mib", [5900, 7800, 12000, 16384])
def test_a_ram_change_is_sized_for_the_node_count_it_has(kube, mem_mib: int) -> None:
    """#1585 — a real RAM change sizes down (or up) as before, after a demote too."""
    _apply(kube, 3)
    _apply(kube, 1)

    _apply(kube, 1, mem_mib)
    want = k8s_api.control_plane_sizing(mem_mib, 1)
    assert _limit(kube) == f"{want['postgres']}Mi"
    assert kube.postgres["cnpg"]["parameters"]["shared_buffers"] == f"{want['shared_buffers']}MB"


def test_a_limit_this_release_does_not_size_is_replaced(kube) -> None:
    """A release whose arithmetic differs, or a hand edit: the key is the
    supervisor's, so it is written back (docs/deployment/APPLIANCE.md)."""
    _apply(kube, 3)
    doc = kube.doc
    for foreign in ("2635Mi", "3Gi", "512Mi", "", None, 2634):
        doc["postgresql"]["resources"]["limits"]["memory"] = foreign
        kube.config = yaml.safe_dump(doc)
        _apply(kube, 1)
        assert _limit(kube) == "1474Mi"


def test_a_limit_without_its_own_connections_is_replaced(kube) -> None:
    """The limit and max_connections are kept as the pair one size gives, never
    one of them beside the other size's."""
    _apply(kube, 9)
    doc = kube.doc
    assert doc["postgresql"]["cnpg"]["parameters"]["max_connections"] == "227"
    doc["postgresql"]["cnpg"]["parameters"]["max_connections"] = "200"
    kube.config = yaml.safe_dump(doc)
    _apply(kube, 1)
    assert _limit(kube) == "1474Mi"


@pytest.mark.parametrize(
    "doc",
    [
        {},
        {"postgresql": None},
        {"postgresql": {"resources": None, "cnpg": None}},
        {"postgresql": {"resources": {"limits": "2634Mi"}, "cnpg": {"parameters": []}}},
        {"postgresql": ["2634Mi"]},
    ],
)
def test_a_document_without_a_usable_limit_is_sized(doc: dict) -> None:
    sized = k8s_api.control_plane_resources(_SEED_MIB, 4, 1)["postgresql"]
    assert k8s_api._postgres_across_shrink(sized, _SEED_MIB, 1, doc) == sized


def test_an_unknown_ram_size_writes_no_memory_key(kube) -> None:
    """No RAM reading sizes nothing, whatever the document holds; the merge
    then leaves the live keys as they are."""
    _apply(kube, 3)
    three = kube.postgres
    _apply(kube, 1, mem_mib=0)
    assert kube.postgres == three


def test_the_callers_sizing_is_not_mutated() -> None:
    three = k8s_api.control_plane_resources(_SEED_MIB, 4, 3)
    one = k8s_api.control_plane_resources(_SEED_MIB, 4, 1)
    before = json.loads(json.dumps(one))
    kept = k8s_api._postgres_across_shrink(one["postgresql"], _SEED_MIB, 1, three)
    assert kept["resources"]["limits"]["memory"] == "2634Mi"
    assert one == before
