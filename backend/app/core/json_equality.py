"""When two values of a JSON column are the same value (#6148).

Python has ``True == 1`` and ``False == 0``; JSON does not. SQLAlchemy decides
whether to UPDATE a JSON column with ``==``, so changing a tag or a custom field
from ``1`` to ``true`` answered 200 and stored nothing.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

# Equal values of one of these types are the same JSON value.
_SCALARS = frozenset({str, int, float})


def json_equal(a: Any, b: Any) -> bool:
    """``a == b``, except that a boolean never equals a number, at any depth.

    Equal numbers stay equal whatever their Python type (``1`` and ``1.0``):
    JSON has one number type, jsonb compares them equal, and a browser sends a
    stored ``1.0`` back as ``1``, which must not read as an edit.
    """
    return bool(a == b) and not _bool_vs_number(a, b)


def _bool_vs_number(a: Any, b: Any) -> bool:
    """Whether two values that compare equal hold a boolean against a number.

    Walks with its own stack: recursion here ran out on nesting that ``==``
    itself handles. It runs on every reassigned JSON column at flush, so the
    common leaves (one object, or two of one scalar type) are passed over.
    """
    todo = [(a, b)]
    while todo:
        a, b = todo.pop()
        if isinstance(a, bool) != isinstance(b, bool):
            return True
        pairs: Iterable[tuple[Any, Any]]
        if isinstance(a, dict):
            pairs = zip(a.values(), map(b.__getitem__, a), strict=True)
        elif isinstance(a, (list, tuple)):
            pairs = zip(a, b, strict=True)
        else:
            continue
        for x, y in pairs:
            if x is not y and (x.__class__ is not y.__class__ or x.__class__ not in _SCALARS):
                todo.append((x, y))
    return False
