"""#6608: Fleet asks before a reboot that takes the control plane away.

A three-node control plane has lost one node. The Rolling Upgrade does not
start then, but the reboot and the upgrade from a node's own row were accepted
without a word, and nobody could sign in on any node until the rebooted one was
back. Both now answer 409 with a question, and go on once the caller
acknowledges it. They ask only when this reboot takes the majority away, and
never when the nodes cannot be read.
"""

from __future__ import annotations

import http.client
import json
import time
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.appliance import CLUSTER_ROLE_MEMBER, Appliance
from app.models.audit import AuditLog
from app.services.appliance import k8s
from app.services.appliance.slot_image_target import SlotImageTarget
from app.services.upgrades import per_node
from tests.test_appliance_control_plane_promote import _admin, _appliance, _hdr, _seed

ETCD = "node-role.kubernetes.io/etcd"
CODE = "control_plane_outage"
ACK = {"acknowledge_control_plane_outage": True}
IMAGE = {
    "desired_appliance_version": "9.9.9",
    "desired_slot_image_url": "https://example.invalid/slot.raw.xz",
}


@pytest.fixture(autouse=True)
def _database_revision(monkeypatch: pytest.MonkeyPatch) -> None:
    """The test database is built from the models and has no ``alembic_version``;
    reading it for the schema question would abort the request's transaction."""

    async def _unknown(_db: AsyncSession) -> None:
        return None

    monkeypatch.setattr("app.services.upgrades.schema_rollback._database_revision", _unknown)


class Cluster:
    """The Kubernetes API as the api pod sees it: only the node list answers."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, **ready: bool) -> None:
        self.ready = ready
        self.unlabelled: set[str] = set()
        self.status = 200
        self.error: Exception | None = None
        self.takes_s = 0.0
        self.reads = 0
        config = k8s._Config(host="k", port=1, token="t", ca_path="", namespace="spatium")
        monkeypatch.setattr(k8s, "get_config", lambda: config)
        monkeypatch.setattr(k8s, "_request", self._request)

    def _request(self, method: str, path: str, **_kw: Any) -> tuple[int, bytes]:
        url = urlsplit(path)
        assert (method, url.path) == ("GET", "/api/v1/nodes"), path
        self.reads += 1
        if self.takes_s:
            time.sleep(self.takes_s)
        if self.error is not None:
            raise self.error
        wanted = parse_qs(url.query).get("labelSelector", [""])[0].partition("=")[0]
        items = []
        for name, up in self.ready.items():
            labels = {} if name in self.unlabelled else {ETCD: "true"}
            if wanted and wanted not in labels:
                continue
            items.append(
                {
                    "metadata": {"name": name, "labels": labels},
                    "status": {
                        "conditions": [{"type": "Ready", "status": "True" if up else "Unknown"}]
                    },
                }
            )
        return self.status, json.dumps({"items": items}).encode()


async def _formed(
    db: AsyncSession, members: int = 2
) -> tuple[dict[str, str], dict[str, Appliance]]:
    """A seed and its members, and the headers of a superadmin."""
    rows = {"seed": await _seed(db)}
    for i in range(1, members + 1):
        rows[f"m{i}"] = await _appliance(db, f"m{i}", cluster_role=CLUSTER_ROLE_MEMBER)
    headers = _hdr(await _admin(db))
    await db.commit()
    return headers, rows


async def _reboot(client: AsyncClient, row: Appliance, headers: dict[str, str], body: Any = None):
    url = f"/api/v1/appliance/appliances/{row.id}/reboot"
    return await client.post(url, headers=headers, **({} if body is None else {"json": body}))


async def _upgrade(client: AsyncClient, row: Appliance, headers: dict[str, str], **extra: Any):
    url = f"/api/v1/appliance/appliances/{row.id}/upgrade"
    return await client.post(url, headers=headers, json={**IMAGE, **extra})


async def _audited(db: AsyncSession, action: str) -> dict[str, Any]:
    rows = (await db.execute(select(AuditLog).where(AuditLog.action == action))).scalars().all()
    assert len(rows) == 1, [r.action for r in rows]
    return rows[0].new_value or {}


# ── one of three is lost ──────────────────────────────────────────────


@pytest.mark.asyncio
async def test_a_reboot_with_one_of_three_lost_is_asked_about_and_goes_on_when_confirmed(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    headers, rows = await _formed(db_session)
    Cluster(monkeypatch, seed=True, m1=True, m2=False)

    r = await _reboot(client, rows["m1"], headers)

    assert r.status_code == 409, r.text
    detail = r.json()["detail"]
    assert detail["code"] == CODE
    assert detail["not_ready"] == ["m2"]
    assert (detail["nodes"], detail["ready"], detail["needed"]) == (3, 2, 2)
    assert "m2 is not Ready" in detail["message"]
    assert "Until m1 is back" in detail["message"]
    assert "nobody can sign in on any node" in detail["message"]
    assert "Kubernetes API" in detail["message"]
    assert "replace it first" in detail["advice"]
    assert "acknowledge_control_plane_outage" in detail["hint"]
    await db_session.refresh(rows["m1"])
    assert rows["m1"].reboot_requested is False  # nothing was asked of the node
    assert (
        await db_session.execute(
            select(AuditLog).where(AuditLog.action == "appliance.reboot_scheduled")
        )
    ).first() is None

    r = await _reboot(client, rows["m1"], headers, ACK)

    assert r.status_code == 200, r.text
    await db_session.refresh(rows["m1"])
    assert rows["m1"].reboot_requested is True
    audit = await _audited(db_session, "appliance.reboot_scheduled")
    assert audit["acknowledge_control_plane_outage"] is True
    assert audit["control_plane_check"]["verdict"] == "outage"
    assert audit["control_plane_check"]["not_ready"] == ["m2"]


@pytest.mark.asyncio
async def test_an_upgrade_with_one_of_three_lost_is_asked_about_and_goes_on_when_confirmed(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    headers, rows = await _formed(db_session)
    Cluster(monkeypatch, seed=True, m1=True, m2=False)

    r = await _upgrade(client, rows["seed"], headers)

    assert r.status_code == 409, r.text
    detail = r.json()["detail"]
    assert detail["code"] == CODE
    assert detail["not_ready"] == ["m2"]
    # The upgrade itself takes nothing away: the reboot it needs does.
    assert "The upgrade needs a reboot of seed" in detail["message"]
    await db_session.refresh(rows["seed"])
    assert rows["seed"].desired_appliance_version is None

    r = await _upgrade(client, rows["seed"], headers, **ACK)

    assert r.status_code == 200, r.text
    await db_session.refresh(rows["seed"])
    assert rows["seed"].desired_appliance_version == "9.9.9"
    audit = await _audited(db_session, "appliance.upgrade_scheduled")
    assert audit["acknowledge_control_plane_outage"] is True
    assert audit["control_plane_check"]["not_ready"] == ["m2"]


@pytest.mark.asyncio
async def test_the_question_comes_before_an_image_that_is_not_there(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The same place as the schema question: before the image is looked up."""
    headers, rows = await _formed(db_session)
    Cluster(monkeypatch, seed=True, m1=True, m2=False)
    body = {
        "desired_appliance_version": "9.9.9",
        "slot_image_id": "00000000-0000-4000-8000-000000000000",
    }
    url = f"/api/v1/appliance/appliances/{rows['m1'].id}/upgrade"
    r = await client.post(url, headers=headers, json=body)
    assert r.status_code == 409, r.text
    r = await client.post(url, headers=headers, json={**body, **ACK})
    assert r.status_code == 422, r.text


@pytest.mark.asyncio
async def test_a_lost_seed_is_named_and_replace_is_not_offered_for_it(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Fleet's Replace refuses the seed, so the advice must not send anybody there."""
    headers, rows = await _formed(db_session)
    Cluster(monkeypatch, seed=False, m1=True, m2=True)

    r = await _reboot(client, rows["m1"], headers)

    assert r.status_code == 409, r.text
    detail = r.json()["detail"]
    assert detail["not_ready"] == ["seed"]
    assert "Replace" not in detail["advice"] and "replace" not in detail["advice"]


@pytest.mark.asyncio
async def test_a_host_name_is_shown_as_typed_and_found_as_k3s_writes_it(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """k3s lowercases the host's name for its Node (#1757)."""
    await _seed(db_session)
    here = await _appliance(db_session, "DDI-Node-1", cluster_role=CLUSTER_ROLE_MEMBER)
    await _appliance(db_session, "DDI-Node-2", cluster_role=CLUSTER_ROLE_MEMBER)
    headers = _hdr(await _admin(db_session))
    await db_session.commit()
    Cluster(monkeypatch, **{"seed": True, "ddi-node-1": True, "ddi-node-2": False})

    r = await _reboot(client, here, headers)

    assert r.status_code == 409, r.text
    assert r.json()["detail"]["not_ready"] == ["DDI-Node-2"]


# ── two nodes: after a Replace, until the new node has joined ─────────


@pytest.mark.asyncio
async def test_two_nodes_need_each_other_with_nobody_lost(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    headers, rows = await _formed(db_session, members=1)
    Cluster(monkeypatch, seed=True, m1=True)

    r = await _reboot(client, rows["m1"], headers)

    assert r.status_code == 409, r.text
    detail = r.json()["detail"]
    assert detail["not_ready"] == []
    assert "not Ready" not in detail["message"]
    assert "2 nodes and needs both" in detail["message"]
    assert "let a third node join" in detail["advice"]
    assert (await _reboot(client, rows["m1"], headers, ACK)).status_code == 200


# ── nobody is asked ───────────────────────────────────────────────────


@pytest.mark.asyncio
@pytest.mark.parametrize("ask", ["reboot", "upgrade"])
@pytest.mark.parametrize(
    ("case", "ready", "target"),
    [
        ("all three are there", {"seed": 1, "m1": 1, "m2": 1}, "m1"),
        ("one of five is lost", {"seed": 1, "m1": 1, "m2": 1, "m3": 1, "m4": 0}, "m1"),
        ("the lost one itself", {"seed": 1, "m1": 0, "m2": 1}, "m1"),
        ("no majority is left", {"seed": 1, "m1": 0, "m2": 0}, "seed"),
        ("one node alone", {"seed": 1}, "seed"),
        ("one node alone, not Ready", {"seed": 0}, "seed"),
    ],
)
async def test_nobody_is_asked_when_this_reboot_takes_no_majority_away(
    client: AsyncClient,
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    ask: str,
    case: str,
    ready: dict[str, int],
    target: str,
) -> None:
    headers, rows = await _formed(db_session, members=len(ready) - 1)
    Cluster(monkeypatch, **{n: bool(up) for n, up in ready.items()})

    r = await (_reboot if ask == "reboot" else _upgrade)(client, rows[target], headers)

    assert r.status_code == 200, f"{case}: {r.text}"
    action = "appliance.reboot_scheduled" if ask == "reboot" else "appliance.upgrade_scheduled"
    assert (await _audited(db_session, action))["control_plane_check"]["verdict"] == "safe"


@pytest.mark.asyncio
async def test_two_of_five_lost_is_asked_about_and_names_both(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    headers, rows = await _formed(db_session, members=4)
    Cluster(monkeypatch, seed=True, m1=True, m2=True, m3=False, m4=False)

    r = await _reboot(client, rows["m2"], headers)

    assert r.status_code == 409, r.text
    detail = r.json()["detail"]
    assert detail["not_ready"] == ["m3", "m4"]
    assert "m3 and m4 are not Ready" in detail["message"]
    assert "all 3 nodes that are left" in detail["message"]
    # Two nodes stay up: the API is away for sure, the sign-in perhaps.
    assert "the Kubernetes API does not answer on any node" in detail["message"]
    assert "sign-in may be away too" in detail["message"]
    assert "nobody can sign in" not in detail["message"]


@pytest.mark.asyncio
async def test_a_node_that_is_no_etcd_member_does_not_count(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """k3s labels the etcd members by itself. A node that only runs pods is
    no vote, up or not."""
    headers, rows = await _formed(db_session)
    cluster = Cluster(monkeypatch, seed=True, m1=True, m2=True, pods1=False, pods2=False)
    cluster.unlabelled = {"pods1", "pods2"}
    assert (await _reboot(client, rows["m1"], headers)).status_code == 200


@pytest.mark.asyncio
@pytest.mark.parametrize("ask", ["reboot", "upgrade"])
async def test_a_data_plane_row_is_never_asked_and_costs_no_read(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, ask: str
) -> None:
    headers, _rows = await _formed(db_session)
    worker = await _appliance(db_session, "worker")
    await db_session.commit()
    cluster = Cluster(monkeypatch, seed=True, m1=True, m2=False)

    r = await (_reboot if ask == "reboot" else _upgrade)(client, worker, headers)

    assert r.status_code == 200, r.text
    assert cluster.reads == 0


@pytest.mark.asyncio
async def test_off_k3s_nothing_is_read_and_nobody_is_asked(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    headers, rows = await _formed(db_session)
    monkeypatch.setattr(k8s, "get_config", lambda: None)
    assert (await _reboot(client, rows["m1"], headers)).status_code == 200


# ── the nodes cannot be read: no refusal and no claim ─────────────────


@pytest.mark.asyncio
@pytest.mark.parametrize("ask", ["reboot", "upgrade"])
@pytest.mark.parametrize(
    ("why", "reason"),
    [
        ("away", "refused"),
        ("breaks off", "IncompleteRead"),
        ("forbidden", "status 403"),
        ("unknown node", "no etcd member named"),
    ],
)
async def test_nodes_that_cannot_be_read_refuse_nothing_and_the_audit_log_says_so(
    client: AsyncClient,
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    ask: str,
    why: str,
    reason: str,
) -> None:
    headers, rows = await _formed(db_session)
    cluster = Cluster(monkeypatch, seed=True, m2=False, **({} if "node" in why else {"m1": True}))
    if why == "away":
        cluster.error = k8s.KubeapiUnavailableError("kubeapi GET /api/v1/nodes: refused")
        from app.services.upgrades import control_plane_outage as outage

        monkeypatch.setattr(outage, "CHECK_BUDGET_S", 0.9)  # under one retry's pause
    elif why == "breaks off":
        cluster.error = http.client.IncompleteRead(b"{")
    elif why == "forbidden":
        cluster.status = 403

    r = await (_reboot if ask == "reboot" else _upgrade)(client, rows["m1"], headers)

    assert r.status_code == 200, r.text
    action = "appliance.reboot_scheduled" if ask == "reboot" else "appliance.upgrade_scheduled"
    check = (await _audited(db_session, action))["control_plane_check"]
    assert check["verdict"] == "unknown"
    assert reason in check["reason"]
    assert check["not_ready"] == []


@pytest.mark.asyncio
async def test_a_slow_kubernetes_api_costs_the_budget_and_no_more(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.services.upgrades import control_plane_outage as outage

    headers, rows = await _formed(db_session)
    cluster = Cluster(monkeypatch, seed=True, m1=True, m2=False)
    cluster.takes_s = 3.0
    monkeypatch.setattr(outage, "CHECK_BUDGET_S", 0.3)

    began = time.monotonic()
    r = await _reboot(client, rows["m1"], headers)
    took = time.monotonic() - began

    assert r.status_code == 200, r.text
    assert took < 2.0, f"the answer took {took:.1f} s with a budget of 0.3 s"


@pytest.mark.asyncio
async def test_one_api_server_that_refuses_while_it_restarts_is_asked_again(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The kubernetes Service spreads connections over every node's API server,
    so the next try may reach one that answers (#2767)."""
    from app.services.upgrades import control_plane_outage as outage

    headers, rows = await _formed(db_session)
    cluster = Cluster(monkeypatch, seed=True, m1=True, m2=False)
    monkeypatch.setattr(outage, "RETRY_EVERY_S", 0.01)
    answer = cluster._request

    def refuse_once(method: str, path: str, **kw: Any) -> tuple[int, bytes]:
        if cluster.reads == 0:
            cluster.reads += 1
            raise k8s.KubeapiUnavailableError("kubeapi GET /api/v1/nodes: refused")
        return answer(method, path, **kw)

    monkeypatch.setattr(k8s, "_request", refuse_once)
    assert (await _reboot(client, rows["m1"], headers)).status_code == 409


# ── the answer that counts is the one at the click ────────────────────


@pytest.mark.asyncio
async def test_the_nodes_are_read_again_at_every_request(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    headers, rows = await _formed(db_session)
    cluster = Cluster(monkeypatch, seed=True, m1=True, m2=False)
    assert (await _reboot(client, rows["m1"], headers)).status_code == 409

    # Back before anybody confirmed: the same request goes through unasked,
    # and a confirmation given meanwhile does no harm.
    cluster.ready["m2"] = True
    assert (await _reboot(client, rows["m1"], headers, ACK)).status_code == 200
    audit = await _audited(db_session, "appliance.reboot_scheduled")
    assert audit["control_plane_check"]["verdict"] == "safe"
    assert (await _reboot(client, rows["seed"], headers)).status_code == 200

    # Lost after a healthy answer: asked, however healthy it was before.
    cluster.ready["m1"] = False
    r = await _reboot(client, rows["m2"], headers)
    assert r.status_code == 409 and r.json()["detail"]["not_ready"] == ["m1"]


@pytest.mark.asyncio
async def test_a_schema_question_and_this_one_each_need_their_own_answer(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.services.upgrades import schema_rollback as sr

    headers, rows = await _formed(db_session)
    Cluster(monkeypatch, seed=True, m1=True, m2=False)

    async def _older(_db: AsyncSession, version: str | None) -> sr.SchemaRollbackCheck:
        return sr.SchemaRollbackCheck("incompatible", version, "a", "bundled", "b", "older")

    monkeypatch.setattr("app.api.v1.appliance.supervisor.check_release_can_run", _older)

    async def codes(**answers: bool) -> str:
        r = await _upgrade(client, rows["m1"], headers, **answers)
        return r.json()["detail"]["code"] if r.status_code == 409 else str(r.status_code)

    schema = {"acknowledge_schema_rollback": True}
    assert await codes() == sr.REFUSAL_CODE
    assert await codes(**ACK) == sr.REFUSAL_CODE
    assert await codes(**schema) == CODE
    assert await codes(**schema, **ACK) == "200"


# ── the Rolling Upgrade is never held up by it ────────────────────────


@pytest.mark.asyncio
async def test_the_rolling_upgrades_own_stamp_and_reboot_are_not_asked(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """It has a pre-flight and a gate per node of its own, and nobody sits in
    front of it to answer. It stamps the row itself, not through Fleet's calls."""
    _headers, rows = await _formed(db_session)
    cluster = Cluster(monkeypatch, seed=True, m1=True, m2=False)
    node = rows["m1"]

    step = await per_node._step_trigger_slot_apply(
        db_session, "m1", "9.9.9", SlotImageTarget(url="https://example.invalid/slot.raw.xz")
    )
    assert step.ok, step.error
    assert node.desired_appliance_version == "9.9.9"

    node.last_upgrade_state = "done"
    node.last_upgrade_progress = {"step": "reboot-pending"}
    await db_session.commit()
    step = await per_node._step_reboot(db_session, "m1", "9.9.9", stamped_at=None, timeout_s=5)
    assert step.ok, step.error
    assert node.reboot_requested is True
    assert cluster.reads == 0


# ── the arithmetic ────────────────────────────────────────────────────


def test_it_asks_exactly_when_this_reboot_takes_the_majority_away() -> None:
    """Every size up to seven and every set of nodes that is up, by brute force."""
    from itertools import product

    from app.services.upgrades.control_plane_outage import judge

    for size in range(1, 8):
        names = [f"n{i}" for i in range(size)]
        for up in product((True, False), repeat=size):
            ready = dict(zip(names, up, strict=True))
            for node in names:
                before = 2 * sum(up) > size
                after = 2 * (sum(up) - ready[node]) > size
                wanted = "outage" if size > 1 and before and not after else "safe"
                assert judge(node, ready).verdict == wanted, (node, ready)
