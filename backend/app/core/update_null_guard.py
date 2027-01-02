"""Refuse an explicit ``null`` on an edit for a column that is NOT NULL (#5885).

The integration edit bodies are all partial (``Field | None = None``) and the
handlers copy ``model_dump(exclude_unset=True)`` onto the row, so a sent
``null`` reaches a NOT NULL column and surfaces as a 500. Declaring
``_no_null = no_null_required(Model)`` in an Update class turns that into a
422; fields whose column is nullable still clear, and omitted fields still
mean "leave it".
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from pydantic import model_validator
from sqlalchemy import inspect as sa_inspect


def no_null_required(orm: type) -> Any:
    mapper: Any = sa_inspect(orm)
    required = {
        attr.key for attr in mapper.column_attrs if not any(c.nullable for c in attr.columns)
    }

    def _check(self: Any) -> Any:
        bad = sorted(f for f in self.model_fields_set if f in required and getattr(self, f) is None)
        if bad:
            raise ValueError(f"{', '.join(bad)} cannot be null")
        return self

    checker: Callable[[Any], Any] = _check
    return model_validator(mode="after")(checker)
