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
from typing import Any, cast

from sqlalchemy import Connection, Table, event, or_, select, update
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

    def rows(*where: Any) -> list[Any]:
        stmt = (
            select(
                _scope.c.kea_subnet_id,
                _scope.c.subnet_id,
                _scope.c.deleted_at,
                _subnet.c.network,
            )
            .join_from(_scope, _subnet, _subnet.c.id == _scope.c.subnet_id)
            .where(_scope.c.group_id == scope.group_id, _scope.c.address_family == family, *where)
        )
        if scope.id is not None:
            stmt = stmt.where(_scope.c.id != scope.id)
        return list(conn.execute(stmt))

    def number(row: Any) -> int:
        if row.kea_subnet_id is not None:
            return row.kea_subnet_id
        return kea_subnet_id_for(str(row.network))

    others = rows(or_(_scope.c.deleted_at.is_not(None), _scope.c.kea_subnet_id.is_(None)))
    trashed = sorted(
        (r for r in others if r.deleted_at is not None), key=lambda r: r.deleted_at, reverse=True
    )
    unset_live = {number(r) for r in others if r.deleted_at is None}

    def held_live(n: int) -> bool:
        return (
            (scope.group_id, family, n) in claimed
            or n in unset_live
            or bool(rows(_scope.c.deleted_at.is_(None), _scope.c.kea_subnet_id == n))
        )

    # A scope recreated where a trashed one stood: the leases in Kea are filed
    # under the trashed scope's number. Its own subnet first, then the same CIDR.
    heirs = [r for r in trashed if r.subnet_id == scope.subnet_id]
    heirs += [r for r in trashed if str(r.network) == cidr]
    for row in heirs:
        if not held_live(number(row)):
            return number(row)

    taken_in_trash = {number(r) for r in trashed}
    n = kea_subnet_id_for(cidr)
    while n > KEA_SUBNET_ID_MAX or n in taken_in_trash or held_live(n):
        n = n + 1 if n < KEA_SUBNET_ID_MAX else 1
    return n


def _pin_unset(conn: Connection, session: Session, *where: Any) -> None:
    """Give unnumbered scopes the number they have in Kea now.

    Read from the database, which still holds the CIDR they were rendered with.
    """
    found = conn.execute(
        select(_scope.c.id, _subnet.c.network)
        .join_from(_scope, _subnet, _subnet.c.id == _scope.c.subnet_id)
        .where(_scope.c.kea_subnet_id.is_(None), *where)
    ).all()
    for scope_id, network in found:
        value = kea_subnet_id_for(str(network))
        loaded = session.identity_map.get(session.identity_key(DHCPScope, scope_id))
        if loaded is not None:
            loaded.kea_subnet_id = value
        else:
            conn.execute(update(_scope).where(_scope.c.id == scope_id).values(kea_subnet_id=value))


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
