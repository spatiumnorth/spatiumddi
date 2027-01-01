"""Whether a view change leaves clients that no view answers (#7378).

Once a group has one view, BIND answers only a client that some view's
``match-clients`` admits; every other client is REFUSED. So a change that takes
clients out of all views (the first view, a narrower list, a deleted catch-all,
an edited ACL) asks for ``acknowledge_refused_clients`` first.

Order does not matter here: it decides which view answers, never whether one
does.
"""

from __future__ import annotations

import ipaddress
import uuid
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass, field

from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.models.dns import DNSAcl, DNSServer, DNSServerGroup, DNSView
from app.services.dns.pool_geo import build_geo_steering

#: ``detail.code`` of the 409. The UI keys its question on it.
REFUSAL_CODE = "view_clients_refused"
ACKNOWLEDGE_HINT = "Resend with acknowledge_refused_clients=true to go on anyway."

Network = ipaddress.IPv4Network | ipaddress.IPv6Network
_ALL: tuple[Network, ...] = (ipaddress.ip_network("0.0.0.0/0"), ipaddress.ip_network("::/0"))

#: An ACL as the evaluation reads it: ``(negate, value)`` in order.
AclEntries = Sequence[tuple[bool, str]]
#: A view as the evaluation reads it: ``(match_clients, match_destinations)``.
ViewLists = tuple[Sequence[str], Sequence[str]]


def _subtract(nets: Collection[Network], taken: Collection[Network]) -> list[Network]:
    left = list(nets)
    for cut in taken:
        rest: list[Network] = []
        for net in left:
            if net.version != cut.version or not net.overlaps(cut):
                rest.append(net)
            elif not net.subnet_of(cut):  # type: ignore[arg-type]
                rest.extend(net.address_exclude(cut))  # type: ignore[arg-type]
        left = rest
    return left


def _within(nets: Collection[Network], others: Collection[Network]) -> bool:
    """True when every address of ``nets`` is in ``others``."""
    # A block inside a union of blocks is inside one block of the collapsed union.
    merged: list[Network] = []
    for version in (4, 6):
        merged += ipaddress.collapse_addresses(n for n in others if n.version == version)  # type: ignore[type-var]
    return all(
        any(net.version == other.version and net.subnet_of(other) for other in merged)  # type: ignore[arg-type]
        for net in nets
    )


@dataclass
class _Match:
    """What an address match list admits.

    ``names`` are the parts no address says (``localnets``): admitted by name.
    ``holes`` are such parts taken out by a ``!`` before the rest was admitted.
    """

    nets: list[Network] = field(default_factory=list)
    names: set[str] = field(default_factory=set)
    holes: set[str] = field(default_factory=set)


def _match(
    elements: Sequence[tuple[bool, str]], acls: Mapping[str, AclEntries], seen: frozenset[str]
) -> _Match:
    out = _Match()
    excluded: list[Network] = []
    for negate, raw in elements:
        body = raw.strip()
        if body.startswith("!"):
            negate, body = True, body[1:].strip()
        lowered = body.lower()
        nets: list[Network] = []
        name: str | None = None
        if lowered == "any":
            nets = list(_ALL)
        elif lowered in ("none", "localhost") or lowered.startswith("key "):
            # No client, the server itself, or only signed requests.
            continue
        else:
            try:
                nets = [ipaddress.ip_network(body, strict=False)]
            except ValueError:
                if body in acls and body not in seen:
                    # A "!" match inside a nested ACL is only "no match" here.
                    sub = _match(acls[body], acls, seen | {body})
                    nets = sub.nets
                    if negate:
                        out.holes |= sub.names
                    else:
                        out.names |= sub.names
                        out.holes |= sub.holes
                else:
                    name = lowered
        if negate:
            excluded += nets
            if name:
                out.holes.add(name)
        else:
            out.nets += _subtract(nets, excluded)
            if name and name not in out.holes:
                out.names.add(name)
    return out


def coverage(views: Collection[ViewLists], acls: Mapping[str, AclEntries]) -> _Match | None:
    """What the views admit together; ``None`` for every client."""
    if not views:
        return None
    whole: list[Network] = []
    total = _Match()
    for clients, destinations in views:
        # A view tied to some of the server's addresses catches nobody else.
        if destinations and not _within(
            _ALL, _match([(False, e) for e in destinations], acls, frozenset()).nets
        ):
            continue
        found = _match([(False, e) for e in (clients or ["any"])], acls, frozenset())
        total.nets += found.nets
        total.names |= found.names
        total.holes |= found.holes
        if not found.holes:
            whole += found.nets
    if _within(_ALL, whole):
        return None
    if _within(_ALL, total.nets) and total.holes <= total.names:
        return None
    return total


def loses_clients(before: _Match | None, after: _Match | None) -> bool:
    """True when some client answered before is answered by no view after."""
    if after is None:
        return False
    if before is None:
        return True
    return bool(
        not _within(before.nets, after.nets)
        or before.names - after.names
        or after.holes - before.holes - after.names
    )


async def acl_map(db: AsyncSession, group_id: uuid.UUID) -> dict[str, list[tuple[bool, str]]]:
    rows = (
        await db.scalars(
            select(DNSAcl).where(DNSAcl.group_id == group_id).options(selectinload(DNSAcl.entries))
        )
    ).all()
    return {
        a.name: [(e.negate, e.value) for e in sorted(a.entries, key=lambda e: e.order)]
        for a in rows
    }


async def view_lists(db: AsyncSession, group_id: uuid.UUID) -> dict[uuid.UUID, ViewLists]:
    rows = (await db.scalars(select(DNSView).where(DNSView.group_id == group_id))).all()
    return {v.id: (list(v.match_clients or []), list(v.match_destinations or [])) for v in rows}


async def refuse_lost_clients(
    db: AsyncSession,
    group_id: uuid.UUID,
    before: tuple[Collection[ViewLists], Mapping[str, AclEntries]],
    after: tuple[Collection[ViewLists], Mapping[str, AclEntries]],
) -> None:
    """409 when going from ``before`` to ``after`` (views, ACLs) loses clients.

    Nothing is asked for a group without a server, which answers nobody, nor
    under geo steering, which renders its own catch-all view.
    """
    if not loses_clients(coverage(*before), coverage(*after)):
        return
    served = await db.scalar(
        select(DNSServer.id)
        .where(DNSServer.group_id == group_id, DNSServer.removing_at.is_(None))
        .limit(1)
    )
    if served is None or (await build_geo_steering(db, group_id)).active:
        return
    group = await db.get(DNSServerGroup, group_id)
    name = group.name if group else str(group_id)
    raise HTTPException(
        status.HTTP_409_CONFLICT,
        detail={
            "code": REFUSAL_CODE,
            "message": (
                f"After this, a client that matches no view of DNS server group {name!r} "
                "is refused (REFUSED) for every name. To answer everyone else, keep a "
                "view that matches 'any', ordered last."
            ),
            "hint": ACKNOWLEDGE_HINT,
        },
    )
