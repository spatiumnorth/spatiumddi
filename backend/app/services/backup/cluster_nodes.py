"""Settle restored control-plane rows against the cluster restored onto (#6269).

A restore keeps the live install's membership (:mod:`.host_intents`, #6256).
With no formed cluster to compare with (a rebuilt node, a lost database) the
archive's roles survive, and every one of them counts towards the control-plane
size: the database is asked for an instance on a node that does not exist, and
with synchronous replication ``required`` it then stops committing. A seed that
no longer exists stays ``primary``, which Fleet can neither replace nor revoke,
and a later promote hands out its dead address (#6270).

The cluster this control plane runs in does know: it has a k8s Node per
control-plane member. So, after the replay, the migration and the identity
carry, a row that holds a ``cluster_role`` and has no Node loses the role. The
row itself stays in Fleet, and the restore names it. When no row is then the
seed, the control-plane appliance that is a Node here is recorded as it.

A row that loses its role is also handed to the seed's eviction, flagged as a
demote's cleanup is, which is what Replace does for such a member. An install
an earlier release left stuck already asks the database for those copies, and
the seed's supervisor puts that scale-down off for as long as one is not ready,
until it is told the node is gone for good. A Node that is only rebooting or cut
off is still a Node, so its row is never touched.

Nothing is changed unless at least one appliance row is a Node of this cluster,
so a Node list that cannot be matched to the registry settles nothing. Docker
Compose and Helm have no rows with a role and are never asked.
"""

from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass, field
from typing import Any

import structlog
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine
from sqlalchemy.pool import NullPool

from app.services.appliance import k8s
from app.services.appliance.ownership import k8s_node_name

logger = structlog.get_logger(__name__)

# The install variants that run a control plane from the start, as
# ``api.v1.appliance.supervisor`` has them.
_SEED_VARIANTS = ("control-plane", "full-stack", "frontend-core")

_ROLES = ("primary", "member")

# What a row that is no node of this cluster is left with: no role and nothing
# pending, as :mod:`.host_intents` leaves a row a formed cluster does not have.
_SET_ASIDE = (
    "cluster_role = NULL",
    "desired_cluster_role = NULL",
    "cluster_join_state = NULL",
    "cluster_join_reason = NULL",
    "cluster_join_state_at = NULL",
    "cluster_transition_id = NULL",
    "cluster_transition_at = NULL",
    "desired_k3s_server_url = NULL",
    "desired_k3s_join_token_encrypted = NULL",
    "evict_requested = DEFAULT",
    "evict_after_demote = DEFAULT",
)

# The same, with the eviction asked of the seed (see the module docstring).
_EVICT = {
    "cluster_join_state": "cluster_join_state = 'evicting'",
    "cluster_join_state_at": "cluster_join_state_at = now()",
    "evict_requested": "evict_requested = true",
    "evict_after_demote": "evict_after_demote = true",
}


@dataclass
class ClusterOutcome:
    set_aside: list[dict[str, str]] = field(default_factory=list)
    seed: str | None = None
    # The roles were compared with this cluster's Nodes, so what the replay
    # said it could not check is answered.
    checked: bool = False
    warnings: list[str] = field(default_factory=list)


def _cluster_node_names() -> set[str] | None:
    """The Node names of the cluster this api runs in. None off Kubernetes."""
    if k8s.get_config() is None:
        return None
    status, items = k8s.list_nodes()
    if status != 200:
        raise k8s.KubeapiUnavailableError(f"node list returned {status}")
    return {str((n.get("metadata") or {}).get("name") or "") for n in items} - {""}


async def settle(db_url: str) -> ClusterOutcome:
    """Take the control-plane role from restored rows that are no node here."""
    from app.db import _json_serializer, task_connect_args  # noqa: PLC0415

    out = ClusterOutcome()
    engine = create_async_engine(
        db_url,
        poolclass=NullPool,
        json_serializer=_json_serializer,
        connect_args=task_connect_args(),
    )
    try:
        async with engine.begin() as conn:
            # ``to_jsonb``: a put-back leaves a schema as old as the archive.
            rows: list[dict[str, Any]] = json.loads(
                (
                    await conn.execute(
                        text(
                            "SELECT coalesce(json_agg(to_jsonb(a)), '[]'::json)::text "
                            "FROM appliance a WHERE a.state = 'approved'"
                        )
                    )
                ).scalar_one()
            )
            holders = [r for r in rows if r.get("cluster_role") in _ROLES]
            if not holders:
                return out
            try:
                nodes = await asyncio.to_thread(_cluster_node_names)
            except k8s.KubeapiUnavailableError as exc:
                logger.warning("backup_restore_cluster_nodes_unreadable", error=str(exc))
                out.warnings.append(
                    f"Could not read this cluster's nodes ({exc}), so the control-plane "
                    "members were not checked against them. Restore the same backup again "
                    "once the Kubernetes API answers."
                )
                return out
            if nodes is None:
                return out
            here = [r for r in rows if k8s_node_name(r.get("hostname")) in nodes]
            if not here:
                return out
            out.checked = True
            gone = [r for r in holders if k8s_node_name(r.get("hostname")) not in nodes]
            if gone:
                have = {
                    c[0]
                    for c in await conn.execute(
                        text(
                            "SELECT column_name FROM information_schema.columns "
                            "WHERE table_schema = 'public' AND table_name = 'appliance'"
                        )
                    )
                }
                # The seed removes etcd members by hostname, so a name another
                # row is joining under is left alone, as after a demote (#6399).
                joining = {
                    k8s_node_name(r.get("hostname"))
                    for r in rows
                    if r.get("cluster_role") not in _ROLES
                    and r.get("desired_cluster_role") == "member"
                }
                for r in gone:
                    # Only with both flags: without ``evict_after_demote`` the
                    # seed reads a Replace and holds the database's size.
                    evict = set(_EVICT) <= have and k8s_node_name(r.get("hostname")) not in joining
                    assignments = ", ".join(
                        _EVICT.get(column, a) if evict else a
                        for a in _SET_ASIDE
                        if (column := a.split(" ")[0]) in have
                    )
                    await conn.execute(
                        text(
                            f"UPDATE appliance SET {assignments} "  # noqa: S608 — fixed columns
                            "WHERE id = CAST(:i AS uuid)"
                        ),
                        {"i": r["id"]},
                    )
                    out.set_aside.append(
                        {
                            "id": str(r["id"]),
                            "hostname": str(r.get("hostname")),
                            "cluster_role": str(r["cluster_role"]),
                        }
                    )
            gone_ids = {r["id"] for r in gone}
            if not any(r["cluster_role"] == "primary" for r in holders if r["id"] not in gone_ids):
                seeds = [r for r in here if r.get("appliance_variant") in _SEED_VARIANTS]
                if len(seeds) == 1:
                    await conn.execute(
                        text(
                            "UPDATE appliance SET cluster_role = 'primary' "
                            "WHERE id = CAST(:i AS uuid)"
                        ),
                        {"i": seeds[0]["id"]},
                    )
                    out.seed = str(seeds[0].get("hostname"))
    finally:
        await engine.dispose()
    if out.set_aside:
        names = ", ".join(
            f"{r['hostname']} (was {'the seed' if r['cluster_role'] == 'primary' else 'a member'})"
            for r in sorted(out.set_aside, key=lambda r: r["hostname"])
        )
        out.warnings.append(
            "Taken out of the control plane, because this cluster has no node of that name: "
            f"{names}. Their rows are still in Fleet and no longer count towards the "
            "control-plane size, and the control plane removes what is left of those nodes "
            "from this cluster, as after Replace, so the database stops waiting for their "
            "copies. Revoke a row once you know its appliance is gone. A node you "
            "install again pairs as a new appliance, which you then promote."
        )
    if out.seed:
        out.warnings.append(f"{out.seed} is now recorded as the control-plane seed.")
    return out
