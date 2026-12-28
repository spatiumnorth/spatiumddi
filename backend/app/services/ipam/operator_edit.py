"""Mark an operator's write on an address row (#6870).

``IPAddress.user_modified_at`` is what every integration mirror asks before it
rewrites a row's host name, status, description or MAC, or deletes the row when
its source goes. Every path where a person writes one of those stamps it here:

    before = edit_snapshot(row)
    ...write the row...
    stamp_operator_edit(row, before)

``tests/test_operator_edit_lock_6870.py`` fails on a new writer that does not.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from app.models.ipam import IPAddress
from app.services.integration_ownership import owning_integration

# In the audit row of an edit that set a mirrored row to ``available``: the
# integration that had the row then (#6908).
FREED_WHILE_MIRRORED = "set_available_while_mirrored"

# What a sync would take back. A tag, custom field, role or icon alone locks
# nothing.
_TEXT_FIELDS = ("hostname", "description", "status", "duid")


def edit_snapshot(row: IPAddress) -> tuple[str, ...]:
    """The mirrored values of ``row``, to compare after a write. No value and
    an empty one are the same, as is a MAC address written another way."""
    mac = str(row.mac_address or "").lower()
    return (
        *(str(getattr(row, f) or "") for f in _TEXT_FIELDS),
        "".join(c for c in mac if c.isalnum()),
    )


def stamp_operator_edit(row: IPAddress, before: Any, *, now: datetime | None = None) -> bool:
    """Stamp ``row`` if the write since :func:`edit_snapshot` changed a value.

    A DHCP lease's mirror is not stamped: the lease owns it.
    """
    if row.auto_from_lease or edit_snapshot(row) == before:
        return False
    row.user_modified_at = now or datetime.now(UTC)
    return True


def freed_while_mirrored(row: IPAddress, old_status: str) -> dict[str, str]:
    """For the audit row of a person's edit that set ``row`` to ``available``
    while an integration had it (#6908). The mirror leaves such a row alone; an
    address freed before its host came makes way for the host."""
    owner = owning_integration(row)
    if owner is None or row.status != "available" or old_status == "available":
        return {}
    return {FREED_WHILE_MIRRORED: owner}
