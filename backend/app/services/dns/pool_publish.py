"""What a DNS pool's providers accept, and what they did not take (#7074).

A pool's records are written by the health check, so a provider's refusal has no
request to answer. The pool API therefore asks about the TTL when it is chosen,
and reads the record ops afterwards so a refused member is not shown as live.
"""

from __future__ import annotations

import ipaddress
import uuid
from collections.abc import Iterable, Sequence

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.drivers.dns import AGENTLESS_DRIVERS, ttl_refusal
from app.drivers.dns._cloud_base import TTL_NOT_SET
from app.models.dns import DNSPool, DNSRecordOp, DNSServer
from app.services.dns import record_ops

# The TTL New Pool starts with, where nothing in the group asks for more.
DEFAULT_POOL_TTL = 30

# The lowest TTL each provider takes on every account. Cloudflare's 30 is for
# Enterprise zones only, which SpatiumDDI cannot tell apart, so its floor here
# is what every other plan takes; ``ttl_refusal`` still lets 30 through.
_POOL_TTL_FLOORS = {"cloudflare": 60, "hetzner": 60, "digitalocean": 30}


async def group_drivers(db: AsyncSession, group_id: uuid.UUID) -> list[str]:
    res = await db.execute(select(DNSServer.driver).where(DNSServer.group_id == group_id))
    return sorted({d for d in res.scalars().all() if d})


def default_pool_ttl(drivers: Iterable[str]) -> int:
    """The TTL of a pool created without one: every server's provider takes it."""
    return max([DEFAULT_POOL_TTL, *(_POOL_TTL_FLOORS.get(d, 0) for d in drivers)])


def pool_ttl_refusal(drivers: Iterable[str], ttl: int) -> str | None:
    """Why one of ``drivers`` cannot publish a pool with ``ttl``, or None."""
    for driver in drivers:
        reason = ttl_refusal(driver, ttl, can_be_empty=False)
        if reason is not None:
            return reason
    return None


def pool_ttl_warning(drivers: Sequence[str], ttl: int) -> str | None:
    """What to tell the operator about a stored pool's TTL, or None.

    A pool stored before the TTL was checked keeps it (nothing is withdrawn),
    and a Cloudflare TTL below 60 is accepted for Enterprise zones.
    """
    refusal = pool_ttl_refusal(drivers, ttl)
    if refusal is not None:
        return f"The provider refuses this pool's records. {refusal}"
    if "cloudflare" in drivers and ttl < _POOL_TTL_FLOORS["cloudflare"]:
        return (
            f"Cloudflare takes a TTL of {ttl} only for Enterprise zones. On any other plan it "
            "refuses the pool's addresses: set the pool's TTL to 60 or more."
        )
    return None


def _address(value: str) -> str:
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return value


def _writes(op: DNSRecordOp, address: str) -> bool:
    record = op.record or {}
    members = (record.get("rrset") or {}).get("members") or []
    values = [record.get("value"), *(m.get("value") for m in members)]
    return any(_address(str(v)) == address for v in values if v)


def _ttl_only(error: str | None) -> bool:
    """The provider took the values and refused their TTL (#7300)."""
    return bool(error and error.startswith(TTL_NOT_SET))


def _taken(op: DNSRecordOp, address: str) -> bool:
    """Whether ``op`` put ``address`` at the provider."""
    return (
        op.op != "delete"
        and (op.state == "applied" or _ttl_only(op.last_error))
        and _writes(op, address)
    )


def _still_there(ops: Sequence[DNSRecordOp], address: str) -> bool:
    """Whether the provider took ``address`` and no removal of it has gone
    through since. A withdrawal can wait behind a refused write (#7294)."""
    taken = [o for o in ops if _taken(o, address)]
    if not taken:
        return False
    last = max(taken, key=lambda o: (o.created_at, o.seq or 0))
    applied = {o.id for o in ops if o.state == "applied"}
    # A removal went through itself, or in the send that superseded it.
    return not any(
        o.op == "delete"
        and (o.id in applied or (o.state == "superseded" and o.superseded_by in applied))
        and record_ops.queued_after(o.created_at, o.seq, last.created_at, last.seq)
        and _writes(o, address)
        for o in ops
    )


def _refusal_of(ops: Sequence[DNSRecordOp], address: str) -> str | None:
    """The provider's words if it does not have ``address``, from one server's
    ops of one name and type."""
    creates = [
        o
        for o in ops
        if o.op == "create" and _address(str((o.record or {}).get("value"))) == address
    ]
    if not creates:
        return None
    latest = max(creates, key=lambda o: (o.created_at, o.seq or 0))
    error = latest.last_error
    # ``applied``, or superseded with no error: it was sent, and taken.
    if latest.state == "applied" or not error or error == record_ops.REQUEUED_CHANGED_MEANWHILE:
        return None
    # Taken before, or by a later write (a new create, or the whole-set write of
    # a TTL change), and not removed since.
    if _still_there(ops, address):
        return None
    return error


async def member_publish_errors(db: AsyncSession, pools: Sequence[DNSPool]) -> dict[uuid.UUID, str]:
    """``{member_id: "<server>: <error>"}`` for the members of ``pools`` that a
    provider did not take. Only agentless servers: nobody else refuses a write
    after the health check has moved on."""
    if not pools:
        return {}
    servers = {
        s.id: s
        for s in (
            await db.execute(
                select(DNSServer).where(
                    DNSServer.group_id.in_({p.group_id for p in pools}),
                    DNSServer.driver.in_(AGENTLESS_DRIVERS),
                )
            )
        )
        .scalars()
        .all()
    }
    if not servers:
        return {}
    wanted = {(p.zone_id, p.record_name.lower(), p.record_type) for p in pools}
    name_sql, type_sql = record_ops._op_name_sql(), record_ops._op_type_sql()
    rows = (
        await db.execute(
            select(DNSRecordOp, name_sql, type_sql).where(
                DNSRecordOp.server_id.in_(list(servers)),
                DNSRecordOp.zone_id.in_({k[0] for k in wanted}),
                name_sql.in_({k[1] for k in wanted}),
                type_sql.in_({k[2] for k in wanted}),
            )
        )
    ).all()
    by_key: dict[tuple[uuid.UUID | None, str, str], dict[uuid.UUID, list[DNSRecordOp]]] = {}
    for op, name, rtype in rows:
        by_key.setdefault((op.zone_id, name, rtype), {}).setdefault(op.server_id, []).append(op)

    out: dict[uuid.UUID, str] = {}
    for pool in pools:
        per_server = by_key.get((pool.zone_id, pool.record_name.lower(), pool.record_type), {})
        for member in pool.members:
            # Out of rotation anyway: an old refusal says nothing about it now.
            if not (pool.enabled and member.enabled and member.last_check_state == "healthy"):
                continue
            address = _address(member.address)
            for server in servers.values():
                if server.group_id != pool.group_id:
                    continue
                ops = per_server.get(server.id, [])
                error = _refusal_of(ops, address)
                # A server that joined after the member was made got it from
                # no health check: Sync with Servers sends it, leaves no op, and
                # a refused TTL refuses the whole record (#7300).
                if (
                    error is None
                    and server.is_enabled
                    and server.created_at > member.created_at
                    and not any(_taken(o, address) for o in ops)
                ):
                    error = ttl_refusal(server.driver, pool.ttl, can_be_empty=False)
                if error is not None:
                    out[member.id] = f"{server.name}: {error}"
    return out
