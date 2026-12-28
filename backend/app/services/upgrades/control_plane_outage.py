"""Does a reboot of this node take the control plane away? (#6608)

The control plane's nodes keep the Kubernetes API's data in etcd, and etcd
answers only while more than half of its members are up. Three nodes with one
lost need both that are left. Whoever reboots one of the two takes the
Kubernetes API away and the sign-in with it, on every node, until it is back.
The Rolling Upgrade does not start with a node down (``preflight.check_quorum``).
The reboot and the upgrade from a node's own row in Fleet were accepted without
a word, so they ask here.

It is a question, not a refusal: 409 with :data:`REFUSAL_CODE`, and the same
request with ``acknowledge_control_plane_outage`` goes on. It is asked only
when THIS reboot takes the majority away. A majority that survives the reboot
(one of five is lost) needs no question, and one that is gone already, or a
node that is itself the lost one, must not be held up: there the reboot may be
the way back.

The members counted are the Nodes k3s labels as etcd members. It sets that
label from the real membership, so a lost node counts until it is taken out,
and a node that only runs pods never does. Ready is the kubelet's word, which
takes about 40 s to change after a node is lost.

Nodes that cannot be read give ``unknown``. That refuses nothing and claims
nothing: the request goes on as it did before, and its audit row says what
could not be read. The look costs :data:`CHECK_BUDGET_S` at most.
"""

from __future__ import annotations

import asyncio
from collections.abc import Mapping
from dataclasses import asdict, dataclass, field, replace
from typing import Any, Literal

import structlog
from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.appliance import CLUSTER_ROLE_MEMBER, CLUSTER_ROLES, Appliance
from app.services.appliance import k8s
from app.services.appliance.ownership import k8s_node_name
from app.services.upgrades import kubeapi_retry

logger = structlog.get_logger(__name__)

Verdict = Literal["safe", "outage", "unknown"]

#: The ``detail.code`` of the 409. The Fleet UI keys its question on it, so it
#: is a contract, not a message.
REFUSAL_CODE = "control_plane_outage"

ETCD_MEMBER_LABEL = "node-role.kubernetes.io/etcd"

#: The longest the look may hold up a click. A connection can land on an API
#: server that is restarting or gone, and a new one is spread again over the
#: nodes (#2767), so an attempt is short and there is time for a second one.
CHECK_BUDGET_S = 8.0
ATTEMPT_TIMEOUT_S = 3.0
RETRY_EVERY_S = 1.0


@dataclass(frozen=True)
class OutageCheck:
    verdict: Verdict
    #: The node to be rebooted.
    node: str
    #: The control plane's nodes, how many are Ready, and how many it needs.
    nodes: int | None = None
    ready: int | None = None
    needed: int | None = None
    not_ready: list[str] = field(default_factory=list)
    #: Why the verdict is ``unknown``.
    reason: str | None = None
    #: For ``outage``: what the reboot takes away, and what is better first.
    message: str | None = None
    advice: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {key: value for key, value in asdict(self).items() if value is not None}


def judge(node: str, ready: Mapping[str, bool]) -> OutageCheck:
    """The verdict, from the etcd members and whether each is Ready. Pure: no I/O."""
    up = sum(ready.values())
    needed = len(ready) // 2 + 1
    takes_majority = len(ready) > 1 and ready[node] and up >= needed > up - 1
    return OutageCheck(
        verdict="outage" if takes_majority else "safe",
        node=node,
        nodes=len(ready),
        ready=up,
        needed=needed,
        not_ready=sorted(name for name, is_up in ready.items() if not is_up),
    )


async def _etcd_members() -> dict[str, bool]:
    """Every etcd member's Node name, and whether it is Ready."""
    status_code, nodes = await asyncio.wait_for(
        kubeapi_retry.read_with_retry(
            lambda: k8s.list_nodes(ETCD_MEMBER_LABEL, timeout=ATTEMPT_TIMEOUT_S),
            what="control_plane_outage_node_list",
            budget_s=CHECK_BUDGET_S,
            interval_s=RETRY_EVERY_S,
        ),
        timeout=CHECK_BUDGET_S,
    )
    if status_code != 200:
        raise k8s.KubeapiUnavailableError(f"kubeapi list nodes status {status_code}")
    return {node["metadata"]["name"]: k8s.is_node_ready(node) for node in nodes}


def _listed(names: list[str]) -> str:
    return " and ".join(filter(None, [", ".join(names[:-1]), names[-1]]))


async def _in_words(db: AsyncSession, check: OutageCheck, *, for_upgrade: bool) -> OutageCheck:
    """Say what the reboot takes away and what is better first, with the names
    as Fleet shows them."""
    rows = await db.execute(
        select(Appliance.hostname, Appliance.cluster_role).where(
            Appliance.cluster_role.in_(CLUSTER_ROLES)
        )
    )
    in_fleet = {k8s_node_name(hostname): (hostname, role) for hostname, role in rows}
    node, *not_ready = (
        in_fleet.get(name, (name, None))[0] for name in (check.node, *check.not_ready)
    )

    if not_ready:
        one = len(not_ready) == 1
        lost = f"{_listed(not_ready)} {'is' if one else 'are'}"
        left = "both nodes" if check.ready == 2 else f"all {check.ready} nodes"
        why = f"{lost} not Ready, and the control plane needs {left} that are left."
        advice = f"It is better to wait until {lost} Ready."
        # Fleet replaces a member. The first node of the control plane it does not.
        if all(in_fleet.get(n, ("", ""))[1] == CLUSTER_ROLE_MEMBER for n in check.not_ready):
            advice += (
                f" If {'it' if one else 'one of them'} is gone for good, replace it first"
                " (Replace on its row in Fleet) and let the new node join."
            )
    else:
        why = f"This control plane has {check.nodes} nodes and needs both."
        advice = "It is better to let a third node join the control plane first."
    if for_upgrade:
        why += f" The upgrade needs a reboot of {node}."
    # The last node left has no database either. A primary that reaches neither
    # the Kubernetes API nor another copy stops itself, and without the API no
    # copy is promoted. With more nodes left it may go on.
    away = (
        "nobody can sign in on any node and the Kubernetes API does not answer."
        if check.ready == 2
        else "the Kubernetes API does not answer on any node, and sign-in may be away too."
    )
    message = f"{why} Until {node} is back from the reboot, {away}"
    return replace(check, node=node, not_ready=not_ready, message=message, advice=advice)


async def check_reboot(
    db: AsyncSession, row: Appliance, *, for_upgrade: bool = False
) -> OutageCheck | None:
    """Look at the nodes as they are now. None when ``row`` is not in a
    control-plane cluster: nothing is read for one."""
    if row.cluster_role not in CLUSTER_ROLES:
        return None
    node = k8s_node_name(row.hostname)
    try:
        ready = await _etcd_members()
        if node not in ready:
            raise LookupError(f"Kubernetes lists no etcd member named {node!r}")
    except Exception as exc:  # noqa: BLE001 (a look, never a reason to fail the request)
        reason = str(exc) or f"no answer from the Kubernetes API within {CHECK_BUDGET_S:g} s"
        logger.warning("control_plane_outage_unknown", node=node, reason=reason)
        return OutageCheck("unknown", node, reason=reason)
    check = judge(node, ready)
    if check.verdict == "outage":
        check = await _in_words(db, check, for_upgrade=for_upgrade)
    logger.info("control_plane_outage_checked", **check.to_dict())
    return check


def enforce(check: OutageCheck | None, *, acknowledged: bool) -> None:
    """Raise the 409 for an ``outage`` the caller did not acknowledge."""
    if check is not None and check.verdict == "outage" and not acknowledged:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            {
                "code": REFUSAL_CODE,
                **check.to_dict(),
                "hint": "Resend with acknowledge_control_plane_outage=true to go on anyway.",
            },
        )
