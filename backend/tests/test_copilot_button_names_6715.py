"""#6715 — the Copilot names the proposal card's buttons, Approve and Reject.

Text the model or the operator reads (tool answers, tool and argument
descriptions, preview texts) must not send anyone to an "Apply" or "Discard"
button: the card has neither.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

import app.services.ai

_AI = Path(app.services.ai.__file__).parent

# "Apply" that is not the card's button.
_NOT_THE_BUTTON = (
    "zone's Apply template dialog",  # the DNS page's own dialog
    "Apply stamps the bundle",  # what applying a DHCP option template does
)


def _texts(path: Path) -> list[tuple[int, str]]:
    """Every string literal in ``path`` except docstrings."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    docstrings = {
        id(node.body[0].value)
        for node in ast.walk(tree)
        if isinstance(node, ast.Module | ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef)
        and node.body
        and isinstance(node.body[0], ast.Expr)
    }
    return [
        (node.lineno, node.value)
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant)
        and isinstance(node.value, str)
        and id(node) not in docstrings
    ]


def test_no_text_names_a_button_the_card_does_not_have() -> None:
    found: list[str] = []
    for path in sorted(_AI.rglob("*.py")):
        for line, text in _texts(path):
            for allowed in _NOT_THE_BUTTON:
                text = text.replace(allowed, "")
            if re.search(r"\b(Apply|Discard)\b", text):
                found.append(f"{path.relative_to(_AI)}:{line}: {text[:80]!r}")
    assert not found, "name the card's buttons, Approve and Reject:\n" + "\n".join(found)
