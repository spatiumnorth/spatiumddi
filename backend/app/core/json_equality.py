"""When two values of a JSON column are the same value (#6148).

Python has ``True == 1`` and ``False == 0``; JSON does not. SQLAlchemy decides
whether to UPDATE a JSON column with ``==``, so changing a tag or a custom field
from ``1`` to ``true`` answered 200 and stored nothing.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any


def json_equal(a: Any, b: Any) -> bool:
    """``a == b``, except that a boolean never equals a number, at any depth.

    Equal numbers stay equal whatever their Python type (``1`` and ``1.0``):
    JSON has one number type, jsonb compares them equal, and a browser sends a
    stored ``1.0`` back as ``1``, which must not read as an edit.
    """
    return bool(a == b) and not _bool_vs_number(a, b)


def _bool_vs_number(a: Any, b: Any) -> bool:
    """Whether two values that compare equal hold a boolean against a number."""
    if isinstance(a, bool) != isinstance(b, bool):
        return True
    if isinstance(a, Mapping):
        return any(_bool_vs_number(v, b[k]) for k, v in a.items())
    if isinstance(a, (list, tuple)):
        return any(map(_bool_vs_number, a, b))
    return False
