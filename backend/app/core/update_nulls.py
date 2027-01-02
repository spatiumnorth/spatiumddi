"""Shared explicit-null semantics for PUT update handlers (#1563, #1564).

Update schemas type every field ``T | None`` so a partial body can omit
what it isn't changing — which makes ``None`` ambiguous between "not
sent", "clear this nullable column" and "null for a NOT NULL column".
Handlers historically resolved that ambiguity in one of two broken
ways:

* ``model_dump(exclude_unset=True)`` + blanket ``setattr`` let an
  explicit null reach a NOT NULL column, where Postgres answered with
  an unhandled 500 (#1564);
* ``model_dump(exclude_none=True)`` silently dropped an explicit null
  for a *nullable* column, so the UI's "clear" action returned 200 and
  changed nothing (#1563, the #1458 defect).

``dhcp/device_policies.py`` (#1564's reference) and ``dhcp/scopes.py``
each solved one half locally. This helper is the shared version both
issues ask for: the caller names, per resource, the fields an explicit
null may CLEAR and the fields it must REJECT, and every other null is
dropped (the old ``exclude_none`` behaviour — a partial-body client
that serialises unmanaged optionals as null must not silently wipe
them, per the scopes rationale).

Contract for ``resolve_update_changes(body, clearable, non_nullable)``:

* field omitted from the body → absent from the result (untouched);
* field sent non-null → present with its value;
* field sent null and in ``clearable`` → present with ``None`` (the
  column is set to NULL);
* field sent null and in ``non_nullable`` → 422 naming the fields,
  mirroring ``device_policies.py``'s message;
* field sent null and in neither set → absent (dropped, not cleared).
"""

from __future__ import annotations

from collections.abc import Collection, Iterable, Mapping
from copy import deepcopy
from datetime import datetime
from decimal import Decimal
from typing import Any

from fastapi import HTTPException
from fastapi.encoders import jsonable_encoder
from pydantic import BaseModel
from sqlalchemy import inspect as sa_inspect
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.json_equality import json_equal
from app.services.audit_redact import is_secret_field_name, redact_audit_value


def resolve_update_changes(
    body: BaseModel,
    *,
    clearable: Collection[str] = (),
    non_nullable: Collection[str] = (),
    exclude: Collection[str] | None = None,
) -> dict[str, Any]:
    """Turn an update body into the ``setattr`` changes dict.

    ``exclude`` names schema fields the handler routes elsewhere than
    the generic setattr loop (credentials, group moves, …); they are
    left out of the result exactly as a ``model_dump(exclude=…)``
    would leave them, and a null sent for one is that other path's
    business, not this helper's.
    """
    changes = body.model_dump(
        exclude_unset=True,
        exclude=set(exclude) if exclude else None,
    )
    clearable_set = set(clearable)
    non_nullable_set = set(non_nullable)
    nulled = sorted(k for k, v in changes.items() if v is None and k in non_nullable_set)
    if nulled:
        raise HTTPException(
            status_code=422,
            detail=(
                f"{', '.join(nulled)} cannot be null. Omit the field to leave it "
                "unchanged, or send a value."
            ),
        )
    return {k: v for k, v in changes.items() if v is not None or k in clearable_set}


def apply_clear_list(body: BaseModel, clear: Collection[str]) -> None:
    """Turn a ``clear`` list into explicit nulls on ``body`` (#1211).

    A generated client cannot send ``null`` for an optional property (swift-
    openapi-generator encodes a ``nil`` optional by omitting the key, which the
    ``exclude_unset`` handlers read as "unchanged"), and #907 publishes the
    nullable fields as plain scalars anyway. So an update schema offers
    ``clear: ["ttl", ...]``, a plain string array. Called from the schema's
    ``model_validator``: each named field becomes ``None`` and is marked as set,
    exactly as if the client had sent the explicit null, so every handler's
    existing null handling applies unchanged. Naming a field in ``clear`` AND
    giving it a value is contradictory, a 422 rather than a guess.
    """
    both = sorted(k for k in clear if getattr(body, k) is not None)
    if both:
        raise ValueError(f"{', '.join(both)}: cannot both be given a value and listed in clear")
    for k in clear:
        setattr(body, k, None)


class _Empty:
    """The one value an empty list and an empty mapping both normalise to."""

    def __repr__(self) -> str:
        return "<empty>"


_EMPTY = _Empty()


def _norm(value: Any) -> Any:
    """A comparable form of ``value``: empty text is NULL, rich types are text.

    A stored NULL and the empty string a dialog posts back for it are the same
    value: every text field an update dialog shows reads both as "not set".
    An empty list and an empty mapping are the same as each other (a dialog
    posts ``[]`` for an options column the row stores as ``{}``) but NOT the
    same as NULL, because for some columns they mean different things: a DNS
    zone's ``allow_transfer`` of NULL inherits the server's list while ``[]``
    narrows transfers to the group's keys, and ``allow_recursion`` /
    ``allow_query_cache`` render ``none`` for ``[]`` but a default for NULL.
    Merging them would leave a real change out of the audit row.

    Mappings and lists are normalised member by member (a dialog posts options
    as the same nested structure the row stores), and anything that is not a
    plain JSON scalar (UUID, ipaddress, Enum, ...) is compared by its text,
    since the row and the request body hold the same value as different types.
    """
    if value is None or value == "":
        return None
    if isinstance(value, (Mapping, list, tuple)) and not value:
        return _EMPTY
    if isinstance(value, Mapping):
        return {str(k): _norm(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_norm(v) for v in value]
    if isinstance(value, (str, int, float, bool, Decimal, datetime)):
        return value
    return str(value)


def _same(old: Any, new: Any, *, unordered: bool) -> bool:
    a, b = _norm(old), _norm(new)
    if unordered and isinstance(a, list) and isinstance(b, list):
        return sorted(map(repr, a)) == sorted(map(repr, b))
    return json_equal(a, b)


def snapshot(obj: Any, keys: Iterable[str]) -> dict[str, Any]:
    """``{key: current value}`` for each key that is a real attribute of ``obj``.

    Taken just before a handler's ``setattr`` loop, it is the ``before`` that
    ``changed_keys`` compares against. A key that is not an attribute (a
    handler-computed marker) is left out so it counts as changed.
    """
    return {k: getattr(obj, k) for k in keys if hasattr(obj, k)}


def changed_keys(
    before: Mapping[str, Any],
    changes: Mapping[str, Any],
    *,
    unordered: Collection[str] = (),
) -> list[str]:
    """The keys of ``changes`` whose value differs from ``before`` (#2463, #3086).

    An update dialog sends every field it shows, so ``changes`` holds keys the
    operator never touched; the audit row names only those that moved. Values
    are compared normalised (see ``_norm``): NULL and empty are the same, and a
    list named in ``unordered`` is compared as a multiset. A key absent from
    ``before`` was added by the handler itself and counts.
    """
    return [
        k
        for k, v in changes.items()
        if k not in before or not _same(before[k], v, unordered=k in unordered)
    ]


# A single audited value longer than this is cut (a long TXT / DKIM record, a
# big option blob) so one edit cannot bloat the append-only audit table.
AUDIT_VALUE_MAX_CHARS = 2048


def audit_value(value: Any) -> Any:
    """``value`` as JSON-safe data, with every long string cut to the cap."""
    value = jsonable_encoder(value)
    if isinstance(value, str):
        if len(value) > AUDIT_VALUE_MAX_CHARS:
            return f"{value[:AUDIT_VALUE_MAX_CHARS]}...[truncated, {len(value)} chars]"
        return value
    if isinstance(value, dict):
        return {k: audit_value(v) for k, v in value.items()}
    if isinstance(value, list):
        return [audit_value(v) for v in value]
    return value


# The key, inside ``old_value`` / ``new_value``, that names the fields whose
# recorded value is not the whole value (cut at the cap, or redacted). An undo
# must never write such a value back; see ``audit_diff``. ``old_value`` carries
# it even when the list is empty: a row without it was written before #883 (or
# by hand) and nothing says its values are whole.
AUDIT_INCOMPLETE_KEY = "_incomplete_fields"


def _record(values: Mapping[str, Any]) -> dict[str, Any] | None:
    """``values`` as they are stored: JSON-safe, cut to the cap, redacted.

    Names every field whose stored form differs from the value itself under
    ``AUDIT_INCOMPLETE_KEY``.
    """
    if not values:
        return None
    # A value that nests a credential under an innocent top-level name (an
    # option dict, free-form tags, a URL carrying user:pass@) never reaches the
    # table: the stored row is also forwarded to syslog / webhooks verbatim.
    stored = redact_audit_value({k: audit_value(v) for k, v in values.items()})
    partial = [k for k, v in values.items() if stored[k] != jsonable_encoder(v)]
    if partial:
        stored[AUDIT_INCOMPLETE_KEY] = partial
    return stored


def audit_diff(
    before: Mapping[str, Any],
    changes: Mapping[str, Any],
    *,
    unordered: Collection[str] = (),
    secret: Collection[str] = (),
) -> dict[str, Any]:
    """``AuditLog`` kwargs for an update: the changed names plus old -> new (#883).

    ``changed_fields`` is ``changed_keys``; ``old_value`` / ``new_value`` hold
    the previous and the new value of exactly those fields, which is what a
    later revert or field-history view reads. A key in ``secret``, or one
    whose NAME looks like a credential, is never recorded by value:
    ``new_value`` gets ``<key>_set`` (whether it now holds a value) and
    ``old_value`` gets nothing. A key absent from ``before`` (one the handler
    added) has a new value only. A value stored only in part (cut at
    ``AUDIT_VALUE_MAX_CHARS``, or holding something redacted) is named in the
    same side's ``AUDIT_INCOMPLETE_KEY``, which ``old_value`` always carries.
    So an old value can be written back only when ``old_value`` has that key,
    the field is a key of ``old_value`` and it is not named there.
    Spread into ``AuditLog(...)``.
    """
    keys = changed_keys(before, changes, unordered=unordered)
    old: dict[str, Any] = {}
    new: dict[str, Any] = {}
    flags: dict[str, bool] = {}
    for k in keys:
        if k in secret or is_secret_field_name(k):
            flags[f"{k}_set"] = changes[k] not in (None, "")
            continue
        if k in before:
            old[k] = before[k]
        new[k] = changes[k]
    new_value = {**(_record(new) or {}), **flags}
    old_value = _record(old)
    if old_value is not None:
        old_value.setdefault(AUDIT_INCOMPLETE_KEY, [])
    return {
        "changed_fields": keys,
        "old_value": old_value,
        "new_value": new_value or None,
    }


# Columns that are not something an edit sets: bookkeeping stamps, recounted
# totals, what discovery / profiling last saw, and links the DNS / DHCP sync
# derives from the row. Left out of an update's diff, so ``changed_fields``
# names what the edit changed and a later undo is not refused over a counter.
_DERIVED_COLUMNS = frozenset(
    {
        "id",
        "created_at",
        "modified_at",
        "user_modified_at",
        "utilization_percent",
        "total_ips",
        "allocated_ips",
        "last_discovery_at",
        "last_seen_at",
        "last_seen_method",
        "last_profiled_at",
        "last_profile_scan_id",
        "fqdn",
        "dns_record_id",
        "reverse_zone_id",
        "static_assignment_id",
        "internal_ip_address_id",
        "external_ip_address_id",
    }
)


def _column_names(obj: Any) -> list[str]:
    return [a.key for a in sa_inspect(type(obj)).column_attrs]


def stored_values(obj: Any) -> dict[str, Any]:
    """Every editable column of ``obj``, copied: an update's ``before``."""
    return {k: deepcopy(getattr(obj, k)) for k in _column_names(obj) if k not in _DERIVED_COLUMNS}


async def lock_stored_values(db: AsyncSession, obj: Any) -> dict[str, Any]:
    """``stored_values`` of the row as it is now, locked until commit (#883).

    The row was read earlier in the request. Without the lock another session
    can change it before the UPDATE: the audit row would then record a value
    that was not the one replaced, and reading the row back would credit the
    other session's change to this edit.
    """
    # ``of``: an eagerly joined relationship's row is read, not locked.
    await db.refresh(obj, with_for_update={"key_share": True, "of": type(obj)})
    return stored_values(obj)


def audit_row_diff(before: Mapping[str, Any], obj: Any) -> dict[str, Any]:
    """``audit_diff`` of every column of ``obj`` against ``stored_values`` (#883).

    For a handler that sets columns itself, clears others as a side effect and
    so cannot name them all up front. ``before`` comes from
    ``lock_stored_values``; flush and refresh ``before``'s columns before
    calling, so ``new_value`` holds each value as the column stores it.
    """
    return audit_diff(before, {k: getattr(obj, k) for k in before})


async def audit_deleted_row(db: AsyncSession, obj: Any) -> dict[str, Any]:
    """``old_value`` for a permanent delete: the whole row (#883).

    Every column, so the row can be created again from the audit entry. A
    credential-named column is recorded only as ``<column>_set`` and named in
    ``AUDIT_INCOMPLETE_KEY``, as is any value stored only in part. The key is
    always present.
    """
    # A flush earlier in the request can leave a column expired (``modified_at``
    # is set by the server), and reading it here would be IO outside an await.
    state = sa_inspect(obj)
    stale = state.unloaded & set(_column_names(obj))
    if state.persistent and stale:
        await db.refresh(obj, attribute_names=sorted(stale))
    values: dict[str, Any] = {}
    secrets: dict[str, bool] = {}
    for k in _column_names(obj):
        v = getattr(obj, k)
        if is_secret_field_name(k):
            secrets[k] = v not in (None, "")
        else:
            values[k] = v
    out = _record(values) or {}
    out.setdefault(AUDIT_INCOMPLETE_KEY, [])
    if secrets:
        out.update({f"{k}_set": is_set for k, is_set in secrets.items()})
        out[AUDIT_INCOMPLETE_KEY] = [
            *out[AUDIT_INCOMPLETE_KEY],
            *(k for k, is_set in secrets.items() if is_set),
        ]
    return out


__all__ = [
    "AUDIT_INCOMPLETE_KEY",
    "apply_clear_list",
    "audit_deleted_row",
    "audit_diff",
    "audit_row_diff",
    "changed_keys",
    "lock_stored_values",
    "resolve_update_changes",
    "snapshot",
    "stored_values",
]
