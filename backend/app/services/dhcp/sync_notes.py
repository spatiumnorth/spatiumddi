"""What saving one side of an address / reservation pair changed on the other (#6120).

An IPAM address and its DHCP reservation are kept in step when either is saved,
so a pair that is already out of step is settled by the next save, even one
that changes only a description. These sentences say what that was: they go
into the save's answer whenever a value on the other side changed that the
caller did not ask to change.

Values (MAC, host name, ...) are named only to a caller who may read the other
object; anyone else is told which fields changed, not what they held. An
approved request's result is also read by its requester, who is not the user
the save ran as, so it names no values either (:func:`values_hidden`).
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Any

from app.core.permissions import user_has_permission
from app.models.auth import User
from app.models.ipam import IPAddress
from app.services.dhcp.normalize import norm_duid, norm_mac
from app.services.tenancy import is_tenant_user

_hide_values: ContextVar[bool] = ContextVar("dhcp_sync_note_hide_values", default=False)


@contextmanager
def values_hidden(hide: bool = True) -> Iterator[None]:
    """Name no values in the notes written inside this block."""
    token = _hide_values.set(hide)
    try:
        yield
    finally:
        _hide_values.reset(token)


@dataclass(frozen=True)
class AddressState:
    """The values of an address that its reservation copies, as they stood."""

    address: str
    status: str
    hostname: str
    mac: str | None
    duid: str | None
    description: str

    @property
    def is_reservation(self) -> bool:
        return self.status == "static_dhcp" and bool(self.mac or self.duid)


def address_state(row: IPAddress) -> AddressState:
    """Snapshot ``row`` before a save writes to it."""
    return AddressState(
        address=str(row.address),
        status=row.status,
        hostname=(row.hostname or "").strip(),
        mac=str(row.mac_address) if row.mac_address else None,
        duid=row.duid or None,
        description=row.description or "",
    )


def _same(field: str, a: str | None, b: str | None) -> bool:
    if field == "MAC" and a and b:
        return norm_mac(a) == norm_mac(b)
    if field == "DUID" and a and b:
        return norm_duid(a) == norm_duid(b)
    return (a or "") == (b or "")


_LABELS = {"mac_address": "MAC", "duid": "DUID", "hostname": "host name"}


def requested_labels(fields: Iterable[str]) -> frozenset[str]:
    """The sentence labels of the reservation fields an update changes."""
    return frozenset(_LABELS[f] for f in fields if f in _LABELS)


def requested_of_new(st: Any) -> frozenset[str]:
    """What a caller creating reservation ``st`` asked of its address: to be a
    reservation (its status) and to carry the values they gave. A value left
    empty was not asked for, so blanking the address's is reported."""
    given = [f for f in _LABELS if getattr(st, f)]
    return requested_labels(given) | {"status"}


def requested_fields(was: AddressState | None, row: IPAddress) -> frozenset[str]:
    """The fields (by their sentence label) this request changed on ``row``."""
    if was is None:
        return frozenset()
    now = address_state(row)
    return frozenset(label for label, old, new in _pairs(was, now) if not _same(label, old, new))


def _pairs(a: AddressState, b: AddressState) -> list[tuple[str, str | None, str | None]]:
    return [
        ("status", a.status, b.status),
        ("MAC", a.mac, b.mac),
        ("DUID", a.duid, b.duid),
        ("host name", a.hostname, b.hostname),
        ("description", a.description, b.description),
    ]


def _quote(value: str | None) -> str:
    if not value:
        return "(none)"
    return f"'{value if len(value) <= 60 else value[:57] + '...'}'"


def _spell(changes: list[tuple[str, str | None, str | None]]) -> str:
    return ", ".join(f"{label} from {_quote(old)} to {_quote(new)}" for label, old, new in changes)


def _may_read_reservation(user: User | None) -> bool:
    """``None`` is a system caller. A tenant user is refused every DHCP route."""
    if _hide_values.get():
        return False
    if user is None:
        return True
    return not is_tenant_user(user) and user_has_permission(user, "read", "dhcp_static")


def _may_read_address(user: User | None, row: IPAddress) -> bool:
    if _hide_values.get():
        return False
    if user is None:
        return True
    return user_has_permission(user, "read", "subnet", str(row.subnet_id)) or user_has_permission(
        user, "read", "ip_address", str(row.id)
    )


def address_overwritten(
    user: User | None,
    was: AddressState,
    row: IPAddress,
    *,
    asked: frozenset[str] = frozenset(),
) -> str | None:
    """A reservation save changed ``row`` in a way the caller did not ask for.

    ``row`` is the address the reservation now sits on; ``was`` is what the
    reservation's address held before, which after a move is another address.
    The description is never copied from a reservation, so it is not compared.
    """
    now = address_state(row)
    changes = [
        (label, old, new)
        for label, old, new in _pairs(was, now)
        if label != "description" and label not in asked and not _same(label, old, new)
    ]
    if not changes:
        return None
    name = f"IPAM address {was.address}"
    if was.address != now.address:
        name += f" (now {now.address})"
    if _may_read_address(user, row):
        return f"{name} was changed to match the reservation: {_spell(changes)}."
    fields = ", ".join(label for label, _old, _new in changes)
    return f"{name} was changed to match the reservation ({fields})."


def reservation_changed(
    user: User | None,
    address: str,
    changes: list[tuple[str, str | None, str | None]],
    *,
    asked: frozenset[str] = frozenset(),
    in_trash: bool = False,
) -> str | None:
    """An address save changed its reservation beyond what the caller edited.

    ``changes`` is ``(label, old, new)`` for the reservation's fields.
    """
    unasked = [
        (label, old, new)
        for label, old, new in changes
        if label not in asked and not _same(label, old, new)
    ]
    if not unasked:
        return None
    where = ", which is in the Trash," if in_trash else ""
    name = f"The DHCP reservation for {address}{where}"
    if _may_read_reservation(user):
        return f"{name} was changed to match the address: {_spell(unasked)}."
    fields = ", ".join(label for label, _old, _new in unasked)
    return f"{name} was changed to match the address ({fields})."


def reservation_removed(
    user: User | None,
    st: Any,
    now: AddressState,
    was: AddressState | None,
    *,
    in_trash: bool = False,
) -> str | None:
    """An address save removed its reservation.

    Silent when the address *was* a reservation before this request: the caller
    ended it (changed its status, or cleared its MAC / DUID). Otherwise the
    address was already out of step and this save settled it. A mirrored row a
    sync rewrote keeps its reservation instead (#6934).
    """
    if was is not None and was.is_reservation:
        return None
    where = ", which is in the Trash," if in_trash else ""
    name = f"The DHCP reservation for {st.ip_address}{where}"
    held = ""
    if _may_read_reservation(user):
        mac = str(st.mac_address) if st.mac_address else None
        parts = [f"MAC {mac}" if mac else f"DUID {st.duid}"]
        if st.hostname:
            parts.append(f"host name {_quote(st.hostname)}")
        held = f" ({', '.join(parts)})"
    why = (
        f"the address's status is '{now.status}', not static_dhcp"
        if now.status != "static_dhcp"
        else "the address holds no MAC or DUID"
    )
    return f"{name}{held} was removed, because {why}."


def reservation_linked(address: str) -> str:
    return f"The DHCP reservation for {address} was linked to this address again."
