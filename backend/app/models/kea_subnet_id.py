"""The Kea subnet id of a DHCP scope (#6867).

Kea files every lease and host under a numeric subnet id. The agent used to
make that number from the CIDR, so a subnet made larger in place became a new
subnet to Kea and every lease it had handed out stopped counting. The number is
now stored on the scope (``DHCPScope.kea_subnet_id``) and sent to the agent.

A ``before_flush`` hook does the work, so no writer of a scope has to:

* a new scope gets the number the agent would have made from its CIDR, or the
  next free one in its server group and address family;
* a scope created where a trashed one stood takes that scope's number over, so
  deleting and recreating a scope still keeps its leases;
* a scope brought back from the Trash whose number a live scope now holds gets
  another;
* a row with no number (written by an older release) is given the one it has in
  Kea today, just before its CIDR changes.

The number is unique among the live scopes of a group and family
(``uq_dhcp_scope_group_kea_subnet_id``). Every member of the group is sent the
same one, which an HA pair needs: it replicates leases by subnet id.
"""

from __future__ import annotations

import hashlib
import ipaddress
import uuid
from collections.abc import Iterable
from typing import Any, cast

from sqlalchemy import Connection, Table, and_, event, or_, select, update
from sqlalchemy import inspect as sa_inspect
from sqlalchemy.orm import Session

from app.models.dhcp import DHCPScope
from app.models.ipam import Subnet

# Kea accepts 1 .. 4294967294.
KEA_SUBNET_ID_MAX = 4294967294

_scope = cast(Table, DHCPScope.__table__)
_subnet = cast(Table, Subnet.__table__)


def kea_subnet_id_for(cidr: str) -> int:
    """The number the agent makes from a CIDR when it is sent none.

    Must stay equal to ``_stable_subnet_id`` in the agent's ``render_kea``.
    ``cidr`` is the string the bundle carries, ``str(subnet.network)``.
    """
    return int.from_bytes(hashlib.sha256(cidr.encode("utf-8")).digest()[:4], "big") or 1


def _next(number: int) -> int:
    return number + 1 if number < KEA_SUBNET_ID_MAX else 1


def fallback_clashes(
    scopes: Iterable[tuple[uuid.UUID, str, int | None, str]],
) -> dict[uuid.UUID, int]:
    """Numbers to send for unnumbered scopes whose CIDR hash is already used.

    ``scopes`` are ``(id, family, stored number, cidr)`` of the scopes rendered
    together. One with no stored number is rendered under the hash of its CIDR,
    which another scope may keep from before a resize or split, and Kea refuses
    a config with one id twice. Only the clashing ones are returned, each with
    the next free number.
    """
    rows = list(scopes)
    taken = {(family, number) for _, family, number, _ in rows if number is not None}
    out: dict[uuid.UUID, int] = {}
    for scope_id, family, stored, cidr in sorted(rows, key=lambda r: str(r[0])):
        if stored is not None:
            continue
        number = hashed = kea_subnet_id_for(cidr)
        while (family, number) in taken:
            number = _next(number)
        taken.add((family, number))
        if number != hashed:
            out[scope_id] = number
    return out


def _canonical(network: Any) -> str:
    return str(ipaddress.ip_network(str(network), strict=False))


def _stored_network(conn: Connection, subnet_id: uuid.UUID) -> str | None:
    value = conn.execute(select(_subnet.c.network).where(_subnet.c.id == subnet_id)).scalar()
    return None if value is None else str(value)


def _allocate(
    conn: Connection,
    scope: DHCPScope,
    cidr: str,
    family: str,
    claimed: set[tuple[uuid.UUID, str, int]],
) -> int:
    """A number for ``scope``, which is new or coming back from the Trash.

    ``claimed`` holds the numbers already given out in this flush, which the
    database does not show yet.
    """

    def number(row: Any) -> int:
        if row.kea_subnet_id is not None:
            return row.kea_subnet_id
        return kea_subnet_id_for(str(row.network))

    def mine(stmt: Any) -> Any:
        stmt = stmt.where(_scope.c.group_id == scope.group_id, _scope.c.address_family == family)
        return stmt if scope.id is None else stmt.where(_scope.c.id != scope.id)

    # This runs once per new scope, and a group can hold thousands of them, live
    # and in the Trash: fetch only the rows that can decide the number (#6867).
    # Those are the unnumbered ones (the few an older release wrote), and the
    # trashed ones of this subnet, this CIDR or this CIDR's hash.
    n = kea_subnet_id_for(cidr)
    found = conn.execute(
        mine(
            select(
                _scope.c.kea_subnet_id,
                _scope.c.subnet_id,
                _scope.c.deleted_at,
                _subnet.c.network,
            ).join_from(_scope, _subnet, _subnet.c.id == _scope.c.subnet_id)
        ).where(
            # Scope columns alone, so that the database drops the other scopes
            # before it joins them to their subnets.
            or_(_scope.c.kea_subnet_id.is_(None), _scope.c.deleted_at.is_not(None)),
            or_(
                _scope.c.kea_subnet_id.is_(None),
                and_(
                    _scope.c.deleted_at.is_not(None),
                    or_(
                        _scope.c.subnet_id == scope.subnet_id,
                        _subnet.c.network == cidr,
                        _scope.c.kea_subnet_id == n,
                    ),
                ),
            ),
        )
    ).all()
    unset_live = {number(r) for r in found if r.deleted_at is None}
    trashed = [r for r in found if r.deleted_at is not None]

    def held_live(candidate: int) -> bool:
        if (scope.group_id, family, candidate) in claimed or candidate in unset_live:
            return True
        stmt = mine(select(_scope.c.kea_subnet_id)).where(
            _scope.c.deleted_at.is_(None), _scope.c.kea_subnet_id == candidate
        )
        return conn.execute(stmt).first() is not None

    # A scope recreated where a trashed one stood: the leases in Kea are filed
    # under the trashed scope's number. Its own subnet first, then the same CIDR,
    # the last one trashed first.
    heirs = sorted(
        (r for r in trashed if r.subnet_id == scope.subnet_id or str(r.network) == cidr),
        key=lambda r: (r.subnet_id == scope.subnet_id, r.deleted_at),
        reverse=True,
    )
    for row in heirs:
        if not held_live(number(row)):
            return number(row)

    held_in_trash = {number(r) for r in trashed}

    def held_trashed(candidate: int) -> bool:
        if candidate in held_in_trash:
            return True
        if candidate == kea_subnet_id_for(cidr):
            return False  # asked for above
        stmt = mine(select(_scope.c.kea_subnet_id)).where(
            _scope.c.deleted_at.is_not(None), _scope.c.kea_subnet_id == candidate
        )
        return conn.execute(stmt).first() is not None

    while n > KEA_SUBNET_ID_MAX or held_live(n) or held_trashed(n):
        n = _next(n)
    return n


def _pin_unset(conn: Connection, session: Session, *where: Any) -> None:
    """Give unnumbered scopes the number they have in Kea now.

    Read from the database, which still holds the CIDR they were rendered with.
    A live one whose number another live scope holds takes the next free one,
    as the bundle sent it (``fallback_clashes``).
    """
    found = conn.execute(
        select(
            _scope.c.id,
            _scope.c.group_id,
            _scope.c.address_family,
            _scope.c.deleted_at,
            _subnet.c.network,
        )
        .join_from(_scope, _subnet, _subnet.c.id == _scope.c.subnet_id)
        .where(_scope.c.kea_subnet_id.is_(None), *where)
        .order_by(_scope.c.id)
    ).all()
    claimed: set[tuple[uuid.UUID, str, int]] = set()
    for row in found:
        value = kea_subnet_id_for(str(row.network))
        if row.deleted_at is None:
            while (row.group_id, row.address_family, value) in claimed or conn.execute(
                select(_scope.c.id).where(
                    _scope.c.group_id == row.group_id,
                    _scope.c.address_family == row.address_family,
                    _scope.c.kea_subnet_id == value,
                    _scope.c.deleted_at.is_(None),
                )
            ).first():
                value = _next(value)
            claimed.add((row.group_id, row.address_family, value))
        loaded = session.identity_map.get(session.identity_key(DHCPScope, row.id))
        if loaded is not None:
            loaded.kea_subnet_id = value
        else:
            conn.execute(update(_scope).where(_scope.c.id == row.id).values(kea_subnet_id=value))


@event.listens_for(Session, "before_flush")
def _number_scopes(session: Session, flush_context: Any, instances: Any) -> None:
    new = [o for o in session.new if isinstance(o, DHCPScope) and o.kea_subnet_id is None]
    restored: list[DHCPScope] = []
    moved: list[uuid.UUID] = []
    resized: list[uuid.UUID] = []
    for obj in session.dirty:
        if isinstance(obj, DHCPScope):
            attrs = sa_inspect(obj).attrs
            if obj.deleted_at is None and attrs.deleted_at.history.has_changes():
                restored.append(obj)
            if attrs.subnet_id.history.has_changes():
                moved.append(obj.id)
        elif isinstance(obj, Subnet):
            if sa_inspect(obj).attrs.network.history.has_changes():
                resized.append(obj.id)
    if not (new or restored or moved or resized):
        return

    conn = session.connection()
    if resized:
        _pin_unset(conn, session, _scope.c.subnet_id.in_(resized))
    if moved:
        _pin_unset(conn, session, _scope.c.id.in_(moved))

    claimed: set[tuple[uuid.UUID, str, int]] = set()
    pending = {o.id: o for o in session.new if isinstance(o, Subnet)}
    for scope in [*restored, *new]:
        subnet = pending.get(scope.subnet_id)
        network = (
            str(subnet.network) if subnet is not None else _stored_network(conn, scope.subnet_id)
        )
        if network is None or scope.group_id is None:
            continue  # the insert fails on its foreign key
        family = scope.address_family or "ipv4"
        number = scope.kea_subnet_id
        if scope in restored:
            if number is None:
                continue
            clash = (scope.group_id, family, number) in claimed or conn.execute(
                select(_scope.c.id).where(
                    _scope.c.group_id == scope.group_id,
                    _scope.c.address_family == family,
                    _scope.c.kea_subnet_id == number,
                    _scope.c.deleted_at.is_(None),
                    _scope.c.id != scope.id,
                )
            ).first() is not None
            if not clash:
                claimed.add((scope.group_id, family, number))
                continue
        number = _allocate(conn, scope, _canonical(network), family, claimed)
        scope.kea_subnet_id = number
        claimed.add((scope.group_id, family, number))
