"""Values a Windows server holds that an earlier release stored damaged.

Before 1.1.2 a TXT record was read as its first string only (#6166), and
non-ASCII text as U+FFFD or ``?`` (#6168). Such a row is still in the
database after an upgrade, beside the correct value on the server. One rule
says which server record a row is a damaged copy of, for Sync with Servers
and for every record-set write:

* **cut**: the text is the first string of a TXT that has two or more;
* **garbled**: the text holds U+FFFD or ``?`` where the server's text holds
  non-ASCII characters, and is otherwise the same.

A write must never replace a correct server value with such a copy, unless
the edit being written replaced that very value (a person typed it), and
must never send U+FFFD. Where more than one server value fits, nothing is
guessed: the write is refused.
"""

from __future__ import annotations

import dataclasses
import re
from collections.abc import Sequence
from typing import Any

import structlog

from app.drivers.dns._txt import txt_strings
from app.drivers.dns._windows_rrset import MAX_TXT_STRING, _chunks
from app.drivers.dns.base import RecordChange, RecordData, RRsetMember

logger = structlog.get_logger(__name__)

REPLACEMENT = "\ufffd"
# A sync does not clear every damaged row, so the refusal says what comes after.
SYNC_FIRST = "run Sync with Servers on this zone, then correct or delete what it still lists"

# Types whose value is a host name, where "?" is never meant.
_HOST_VALUED = frozenset({"CNAME", "DNAME", "NS", "PTR", "MX", "SRV"})

_DAMAGE_RUN = re.compile("([\ufffd?]+)")


class DamagedRefusal(ValueError):
    """A change :func:`reconcile` will not write."""


def holds_replacement(*texts: str | None) -> bool:
    return any(REPLACEMENT in (t or "") for t in texts)


def unreadable_row(rtype: str, name: str, value: str) -> bool:
    """Whether a stored record cannot be sent as it is, whatever the server
    holds: its name or host-name value lost a character, or its value holds
    U+FFFD. A "?" in any other value (a TXT "really?") is ordinary."""
    if "?" in name or holds_replacement(name, value):
        return True
    return rtype.upper() in _HOST_VALUED and "?" in (value or "")


def garbled(damaged: str, wire: str) -> bool:
    """Whether ``damaged`` is ``wire`` with non-ASCII characters lost."""
    if damaged == wire or wire.isascii():
        return False
    parts = _DAMAGE_RUN.split(damaged)
    if len(parts) == 1:
        return False
    pattern = []
    for index, part in enumerate(parts):
        if not index % 2:
            pattern.append(re.escape(part))
            continue
        only_replacement = set(part) == {REPLACEMENT}
        lost = r"[^\x00-\x7f]" if only_replacement else r"(?:\?|[^\x00-\x7f])"
        pattern.append(f"((?:{lost}){{1,{2 * len(part)}}})")
    found = re.fullmatch("".join(pattern), wire)
    return found is not None and not "".join(found.groups()).isascii()


def txt_text(value: str) -> str:
    """The content of a stored TXT value, its strings joined."""
    return b"".join(txt_strings(value or "")).decode("utf-8", "replace")


def _unicode_label(label: str) -> str:
    if not label.startswith("xn--"):
        return label
    try:
        return label[4:].encode("ascii").decode("punycode")
    except UnicodeError:
        return label


def _name_form(value: str) -> str:
    """A name target as it is compared. A read gives ``xn--`` labels, and a
    damaged copy is of the letters those stand for, so they are decoded."""
    text = (value or "").strip().lower().rstrip(".")
    return ".".join(_unicode_label(label) for label in text.split("."))


def _struct(rtype: str, record: Any) -> tuple[Any, ...]:
    if rtype == "MX":
        return (record.priority,)
    if rtype == "SRV":
        return (record.priority, record.weight, record.port)
    return ()


def same_content(rtype: str, value: str, other: str) -> bool:
    if rtype == "TXT":
        return txt_text(value) == txt_text(other)
    return _name_form(value) == _name_form(other)


def damaged_value(rtype: str, value: str, wire: str) -> bool:
    """Whether ``value`` is a damaged copy of the server's ``wire`` value."""
    if same_content(rtype, value, wire):
        return False
    if rtype != "TXT":
        return garbled(_name_form(value), _name_form(wire))
    text = txt_text(value)
    strings = txt_strings(wire or "")
    joined = b"".join(strings)
    if garbled(text, joined.decode("utf-8", "replace")):
        return True
    firsts = [strings[0]] if len(strings) > 1 else []
    # A long plain value reads back the same whether Windows holds it cut at
    # 254 or 255 octets (``txt_from_windows``), so either may be the first.
    if not (wire or "").lstrip().startswith('"') and len(joined) > MAX_TXT_STRING:
        firsts.append(_chunks(joined, MAX_TXT_STRING)[0])
    for raw in firsts:
        first = raw.decode("utf-8", "replace")
        if text == first or garbled(text, first):
            return True
    return False


def matches(rtype: str, member: Any, current: Sequence[RecordData]) -> list[RecordData]:
    """The distinct server records ``member`` is a damaged copy of; none when
    the server holds ``member`` itself."""
    struct = _struct(rtype, member)
    found: list[RecordData] = []
    for held in current:
        if _struct(rtype, held) != struct:
            continue
        if same_content(rtype, member.value, held.value):
            return []
        if damaged_value(rtype, member.value, held.value):
            if not any(same_content(rtype, held.value, f.value) for f in found):
                found.append(held)
    return found


def _on_server(rtype: str, member: Any, current: Sequence[RecordData]) -> bool:
    return any(
        _struct(rtype, held) == _struct(rtype, member)
        and same_content(rtype, member.value, held.value)
        for held in current
    )


def suspect(change: RecordChange) -> bool:
    """Whether a non-TXT change holds text that may be damaged, so the server
    has to be read before it is written. (TXT is always read: a cut value
    holds no sign of it.)"""
    texts = [change.record.name, change.record.value]
    if change.rrset is not None:
        texts += [m.value for m in change.rrset.members]
    return any(REPLACEMENT in (t or "") or "?" in (t or "") for t in texts)


def _replaced_by_edit(rtype: str, held: RecordData, change: RecordChange) -> bool:
    """Whether the edit behind ``change`` replaced ``held`` itself. The row held
    the server's value in full, so a new value that looks like a cut or garbled
    copy of it was typed (#7417)."""
    return any(
        _struct(rtype, old) == _struct(rtype, held) and same_content(rtype, old.value, held.value)
        for old in change.replaces
    )


def reconcile(change: RecordChange, current: Sequence[RecordData]) -> RecordChange | None:
    """``change`` as it may be written over ``current``, what the server holds
    at its name and type. ``None`` means there is nothing to write. Raises
    :class:`DamagedRefusal` when it may not be written.
    """
    record = change.record
    rtype = record.record_type.upper()
    where = f"the {rtype} records at {record.name or '@'!r}"
    removing = change.op == "delete"
    # No name Windows was given holds U+FFFD or "?": such a row is a damaged
    # read. There is nothing under it to remove.
    if holds_replacement(record.name) or "?" in record.name:
        if removing:
            return None
        raise DamagedRefusal(
            f"the name {record.name!r} holds a character that could not be read "
            f"(U+FFFD or ?), so nothing was written: {SYNC_FIRST}"
        )
    if not removing:
        if holds_replacement(record.value):
            raise DamagedRefusal(
                f"the new value of {where} holds a character that could not be read "
                f"(U+FFFD), so nothing was written: retype it, or {SYNC_FIRST}"
            )
        if any(
            not _replaced_by_edit(rtype, held, change) for held in matches(rtype, record, current)
        ):
            raise DamagedRefusal(
                f"the value of {where} is a cut or garbled copy of what the server "
                f"holds, so nothing was written: {SYNC_FIRST}"
            )

    if change.rrset is None:
        if not removing or not record.value:
            return change
        found = matches(rtype, record, current)
        if len(found) > 1:
            raise DamagedRefusal(f"{where} on the server match it more than once: {SYNC_FIRST}")
        if not found:
            return change
        return dataclasses.replace(change, record=dataclasses.replace(record, value=found[0].value))

    kept: list[RRsetMember] = []
    lost: list[RRsetMember] = []
    claimed: list[RecordData] = []
    for member in change.rrset.members:
        changed = (
            not removing
            and member.value == record.value
            and _struct(rtype, member) == _struct(rtype, record)
        )
        if changed or _on_server(rtype, member, current):
            kept.append(member)
            continue
        found = matches(rtype, member, current)
        if len(found) > 1:
            raise DamagedRefusal(
                f"a stored value of {where} could be more than one of the server's, "
                f"so nothing was written: {SYNC_FIRST}"
            )
        if found:
            held = found[0]
            claimed.append(held)
            kept.append(
                RRsetMember(
                    value=held.value,
                    priority=held.priority,
                    weight=held.weight,
                    port=held.port,
                )
            )
        elif holds_replacement(member.value):
            lost.append(member)
        else:
            kept.append(member)

    if removing and record.value:
        stands_for = [
            held
            for held in matches(rtype, record, current)
            if not any(same_content(rtype, held.value, k.value) for k in kept)
        ]
        if len(stands_for) > 1:
            raise DamagedRefusal(
                f"the value being removed from {where} could be more than one of the "
                f"server's, so nothing was written: {SYNC_FIRST}"
            )

    if lost:
        # A server value nothing accounts for may be the one such a row stands
        # for, and writing the set without it would remove it.
        unaccounted = [
            held
            for held in current
            if not txt_or_value(rtype, held).isascii()
            and not any(same_content(rtype, held.value, k.value) for k in kept)
        ]
        if unaccounted:
            raise DamagedRefusal(
                f"a stored value of {where} holds a character that could not be read "
                f"(U+FFFD) and matches nothing on the server, so nothing was written: "
                f"{SYNC_FIRST}"
            )
        for member in lost:
            logger.warning(
                "windows_dns_damaged_value_not_written",
                name=record.name,
                type=rtype,
                value=member.value[:80],
            )

    members: list[RRsetMember] = []
    for member in kept:
        if not any(
            _struct(rtype, m) == _struct(rtype, member)
            and same_content(rtype, m.value, member.value)
            for m in members
        ):
            members.append(member)
    return dataclasses.replace(
        change, rrset=dataclasses.replace(change.rrset, members=tuple(members))
    )


def txt_or_value(rtype: str, record: Any) -> str:
    return txt_text(record.value) if rtype == "TXT" else record.value or ""


__all__ = [
    "DamagedRefusal",
    "REPLACEMENT",
    "damaged_value",
    "garbled",
    "holds_replacement",
    "matches",
    "reconcile",
    "suspect",
    "unreadable_row",
]
