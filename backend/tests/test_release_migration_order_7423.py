"""An upgrade from any release runs every migration it lacks (#7423).

CI runs ``scripts/release_schema_heads.py --order`` over the release tags; here
is the comparison itself, on small trees.
"""

from __future__ import annotations

import importlib.util
import pathlib
from types import ModuleType

import pytest

_SCRIPT = pathlib.Path(__file__).resolve().parents[2] / "scripts" / "release_schema_heads.py"

pytestmark = pytest.mark.skipif(not _SCRIPT.exists(), reason="scripts/ not in this checkout")


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("release_schema_heads", _SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# The hotfix took ``deny`` out of the next release, where it had come third.
_HOTFIX = {"base": (), "deny": ("base",)}
_WRONG = {"base": (), "anchor": ("base",), "status": ("anchor",), "deny": ("status",)}
_RIGHT = {"base": (), "deny": ("base",), "anchor": ("deny",), "status": ("anchor",)}


def test_a_migration_in_front_of_a_released_one_is_reported() -> None:
    problems, compared = _load().order_problems(_WRONG, {"1.1.2": _HOTFIX})
    assert compared == 1
    assert problems == [
        "1.1.2: an upgrade from it never runs anchor",
        "1.1.2: an upgrade from it never runs status",
    ]


def test_the_release_s_own_order_is_accepted() -> None:
    releases = {"1.1.1": {"base": ()}, "1.1.2": _HOTFIX}
    assert _load().order_problems(_RIGHT, releases) == ([], 2)


def test_a_migration_a_release_ran_may_not_move_behind_its_head_or_vanish() -> None:
    script = _load()
    release = {"base": (), "a": ("base",), "b": ("a",)}
    moved = {"base": (), "b": ("base",), "a": ("b",)}
    assert script.order_problems(moved, {"1.0.0": release})[0] == [
        "1.0.0: it ran a, and this tree runs it a second time"
    ]
    gone = {"base": (), "b": ("base",)}
    assert script.order_problems(gone, {"1.0.0": release})[0] == [
        "1.0.0: it ran a, and this tree has no such migration any more"
    ]


def test_a_newer_release_is_not_compared() -> None:
    newer = {**_RIGHT, "later": ("status",)}
    assert _load().order_problems(_RIGHT, {"9.0.0": newer}) == ([], 0)


def test_both_sides_of_a_merge_count_as_done() -> None:
    merged = {"base": (), "a": ("base",), "b": ("base",), "m": ("a", "b")}
    assert _load().order_problems(merged, {"1.0.0": merged}) == ([], 1)
