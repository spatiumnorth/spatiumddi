"""The commands that call CNPG's kubectl plugin are ones kubectl takes (#7070).

``kubectl -n spatium cnpg destroy ...`` stood first in the guide for a stuck
database copy. kubectl takes no option before the name of a plugin ("flags cannot
be placed before plugin name"), so it failed on every system.
"""

from __future__ import annotations

import pathlib
import re

import pytest

_REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
_OPTION_FIRST = re.compile(r"\bkubectl(?:\s+--?[a-z][\w-]*(?:[= ][^\s-]\S*)?)+\s+cnpg\b")
_WHERE = ("docs/**/*.md", "charts/**/*.md", "k8s/**/*", "agent/supervisor/spatium_supervisor/*.py")

@pytest.mark.parametrize(
    ("command", "refused"),
    [
        ("kubectl -n spatium cnpg destroy c 3", True),
        ("kubectl --namespace=spatium cnpg status c", True),
        ("kubectl --context x -n spatium cnpg promote c c-2", True),
        ("kubectl cnpg destroy c 3 -n spatium", False),
        ("kubectl -n spatium get cluster cnpg", False),
    ],
)
def test_the_rule_is_kubectls(command: str, refused: bool) -> None:
    assert bool(_OPTION_FIRST.search(command)) is refused


def test_no_command_has_an_option_before_the_plugin() -> None:
    files = [p for pattern in _WHERE for p in _REPO_ROOT.glob(pattern) if p.is_file()]
    assert any("kubectl cnpg " in p.read_text(errors="replace") for p in files)
    found = [
        f"{p.relative_to(_REPO_ROOT)}: {hit.group(0)}"
        for p in files
        for hit in _OPTION_FIRST.finditer(p.read_text(errors="replace"))
    ]
    assert found == []
