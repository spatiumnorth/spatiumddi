"""Which address sets a caller may see (#103).

One rule for the REST routes and the Copilot / MCP tools, written twice over:
:func:`can_read_set` answers for a row already loaded, and
:func:`narrow_to_readable_sets` puts the same rule into a query, so that
ordering, ``LIMIT``, a text search and a count only ever run over rows the
caller may see.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable
from typing import Any

from sqlalchemy import Select, any_, bindparam
from sqlalchemy.dialects.postgresql import ARRAY, UUID

from app.core.permissions import (
    _token_covers_type,
    has_any_grant_for,
    permitted_resource_ids,
    user_has_permission,
)
from app.models.address_set import AddressSet
from app.models.auth import User


def can_read_set(user: User, row: AddressSet) -> bool:
    """Read-model (#103): a set is visible only to a caller who can READ its
    parent subnet. The coarse gate only proves the caller holds *some*
    address_set permission; this scopes each row to the subnet it carves from
    so a delegate can't enumerate the whole fleet.

    A caller admitted only by a ``write`` / ``delete`` grant (#5641: no ``read``
    on address sets) sees just the sets it holds that grant on, by id."""
    if not user_has_permission(user, "read", "subnet", row.subnet_id):
        return False
    if _reads_any_set(user):
        return True
    return any(user_has_permission(user, a, "address_set", row.id) for a in ("write", "delete"))


def _reads_any_set(user: User) -> bool:
    """A type-level read, or a ``read`` grant scoped to some row that a
    resource-scoped token's own grants do not narrow away."""
    if user_has_permission(user, "read", "address_set"):
        return True
    return has_any_grant_for(user, "read", "address_set") and _token_covers_type(
        user, ("read",), "address_set"
    )


def narrow_to_readable_sets(stmt: Select, user: User) -> Select:
    """``stmt``, a select over ``AddressSet``, limited to the rows
    :func:`can_read_set` admits."""
    subnets = permitted_resource_ids(user, "read", "subnet")
    if subnets is not None:
        stmt = stmt.where(_is_one_of(AddressSet.subnet_id, subnets))
    if not _reads_any_set(user):
        written = permitted_resource_ids(user, "write", "address_set")
        deletable = permitted_resource_ids(user, "delete", "address_set")
        if written is not None and deletable is not None:
            stmt = stmt.where(_is_one_of(AddressSet.id, written | deletable))
    return stmt


def _is_one_of(column: Any, ids: Iterable[str]) -> Any:
    """``column`` is one of ``ids``, as one array parameter however many there
    are. An id not written as ``str(uuid)`` writes it matches no row, as in a
    permission check."""
    values = []
    for value in ids:
        try:
            parsed = uuid.UUID(value)
        except ValueError:
            continue
        if str(parsed) == value:
            values.append(parsed)
    return column == any_(bindparam(None, values, type_=ARRAY(UUID(as_uuid=True))))
