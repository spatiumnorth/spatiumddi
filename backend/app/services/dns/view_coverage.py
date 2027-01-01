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
from bisect import bisect_left
from collections.abc import Collection, Iterable, Mapping, Sequence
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

#: Addresses as inclusive ``(first, last)`` ranges on one number line: IPv4 at
#: its own value, IPv6 above it. Ranges and not blocks, so that a list of many
#: ``!`` hosts stays as short as it was written.
Range = tuple[int, int]
_V6 = 1 << 32
_ALL: tuple[Range, ...] = ((0, _V6 + (1 << 128) - 1),)

#: An ACL as the evaluation reads it: ``(negate, value)`` in order.
AclEntries = Sequence[tuple[bool, str]]
#: A view as the evaluation reads it: ``(match_clients, match_destinations)``.
ViewLists = tuple[Sequence[str], Sequence[str]]


def _range(net: ipaddress.IPv4Network | ipaddress.IPv6Network) -> Range:
    base = _V6 if net.version == 6 else 0
    return base + int(net.network_address), base + int(net.broadcast_address)


def _take(decided: list[Range], new: Range) -> list[Range]:
    """Add ``new`` to ``decided`` (sorted, apart) and return its parts that
    were not in it. The ranges it meets become one, so a whole list costs about
    one sort."""
    first, last = new
    start = bisect_left(decided, first, key=lambda r: r[1] + 1)
    end = start
    gaps: list[Range] = []
    at = first
    while end < len(decided) and decided[end][0] <= last + 1:
        lo, hi = decided[end]
        if lo > at:
            gaps.append((at, lo - 1))
        at = max(at, hi + 1)
        end += 1
    if at <= last:
        gaps.append((at, last))
    if start < end:
        first, last = min(first, decided[start][0]), max(last, decided[end - 1][1])
    decided[start:end] = [(first, last)]
    return gaps


def _merged(ranges: Iterable[Range]) -> list[Range]:
    out: list[Range] = []
    for lo, hi in sorted(ranges):
        if out and lo <= out[-1][1] + 1:
            out[-1] = (out[-1][0], max(out[-1][1], hi))
        else:
            out.append((lo, hi))
    return out


def _within(ranges: Iterable[Range], others: Iterable[Range]) -> bool:
    """True when every address of ``ranges`` is in ``others``."""
    union = _merged(others)
    i = 0
    for lo, hi in _merged(ranges):
        while i < len(union) and union[i][1] < hi:
            i += 1
        if i == len(union) or union[i][0] > lo:
            return False
    return True


@dataclass
class _Match:
    """What an address match list admits.

    ``names`` are the parts no address says (``localnets``): admitted by name.
    ``holes`` are such parts taken out by a ``!`` before the rest was admitted.
    """

    nets: list[Range] = field(default_factory=list)
    names: set[str] = field(default_factory=set)
    holes: set[str] = field(default_factory=set)


def _match(
    elements: Sequence[tuple[bool, str]], acls: Mapping[str, AclEntries], seen: frozenset[str]
) -> _Match:
    out = _Match()
    # The first element that covers an address decides it.
    decided: list[Range] = []
    for negate, raw in elements:
        body = raw.strip()
        if body.startswith("!"):
            negate, body = True, body[1:].strip()
        lowered = body.lower()
        nets: list[Range] = []
        name: str | None = None
        if lowered == "any":
            nets = list(_ALL)
        elif lowered in ("none", "localhost") or lowered.startswith("key "):
            # No client, the server itself, or only signed requests.
            continue
        else:
            try:
                nets = [_range(ipaddress.ip_network(body, strict=False))]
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
        fresh = [gap for net in nets for gap in _take(decided, net)]
        if not negate:
            out.nets += fresh
        if name and negate:
            out.holes.add(name)
        elif name and name not in out.holes:
            out.names.add(name)
    return out


def coverage(views: Collection[ViewLists], acls: Mapping[str, AclEntries]) -> _Match | None:
    """What the views admit together; ``None`` for every client."""
    if not views:
        return None
    whole: list[Range] = []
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
