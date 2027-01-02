"""Guard (#5527): an Update schema bounds a text field no looser than its Create.

A create refuses an over-long value with a 422 naming the field. An edit
that declares the same field unbounded lets the value reach the column,
and the DB error comes back as the nameless catch-all 422 (or, on a
site, as a bogus 409). Every ``XCreate`` / ``XUpdate`` pair under
``app.api.v1`` is checked: where Create bounds a ``str`` field,
Update must bound it at the same width or tighter.
"""

from __future__ import annotations

import importlib
import pkgutil
import types
import typing
from typing import Any

from pydantic import BaseModel

import app.api.v1 as api_v1


def _max_length(info: Any) -> int | None:
    for m in info.metadata:
        v = getattr(m, "max_length", None)
        if v is not None:
            return int(v)
    return None


def _is_str(info: Any) -> bool:
    ann = info.annotation
    args = typing.get_args(ann)
    if isinstance(ann, types.UnionType) or typing.get_origin(ann) is typing.Union:
        return str in args
    return ann is str


def _models() -> dict[str, type[BaseModel]]:
    out: dict[str, type[BaseModel]] = {}
    for mod in pkgutil.walk_packages(api_v1.__path__, "app.api.v1."):
        m = importlib.import_module(mod.name)
        for name, obj in vars(m).items():
            if (
                isinstance(obj, type)
                and issubclass(obj, BaseModel)
                and obj.__module__ == m.__name__
            ):
                out[f"{m.__name__}.{name}"] = obj
    return out


def _pairs() -> list[tuple[str, type[BaseModel], type[BaseModel]]]:
    models = _models()
    pairs = []
    for key, create in models.items():
        if not key.endswith("Create"):
            continue
        for suffix in ("Update", "Patch"):
            upd = models.get(key[: -len("Create")] + suffix)
            if upd is not None:
                pairs.append((key, create, upd))
    return pairs


def test_update_bounds_text_fields_like_create() -> None:
    pairs = _pairs()
    assert len(pairs) > 20, "pair discovery broke"
    bad = []
    for key, create, upd in pairs:
        for fname, cinfo in create.model_fields.items():
            cmax = _max_length(cinfo)
            uinfo = upd.model_fields.get(fname)
            if cmax is None or uinfo is None or not _is_str(cinfo) or not _is_str(uinfo):
                continue
            umax = _max_length(uinfo)
            if umax is None or umax > cmax:
                bad.append(f"{key[:-6]}Update.{fname}: create max {cmax}, update max {umax}")
    assert not bad, "Update looser than Create:\n" + "\n".join(bad)
