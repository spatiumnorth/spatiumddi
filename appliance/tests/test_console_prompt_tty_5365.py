"""Console prompts must reach the tty, not the journal (#5365).

Builtin ``input(prompt)`` writes its prompt to stderr when ``readline`` is not
loaded, and both console units send stderr to the journal, so the F3 pods
picker waited on a line with nothing on screen. Prompts go through rich's
``console.input`` (stdout, the tty). The script imports rich/psutil at load
time, so it is inspected as source rather than imported.
"""

from __future__ import annotations

import ast
from pathlib import Path

CONSOLE = Path(__file__).resolve().parents[1] / "mkosi.extra/usr/local/bin/spatium-console"
UNITS = Path(__file__).resolve().parents[1] / "mkosi.extra/etc/systemd/system"


def test_no_builtin_input_with_a_prompt() -> None:
    tree = ast.parse(CONSOLE.read_text())
    bad = [
        n.lineno
        for n in ast.walk(tree)
        if isinstance(n, ast.Call)
        and isinstance(n.func, ast.Name)
        and n.func.id == "input"
        and (n.args or n.keywords)
    ]
    assert bad == [], f"input(prompt) writes to stderr (journal); use console.input: {bad}"


def test_pods_picker_prompts_through_console() -> None:
    src = CONSOLE.read_text()
    assert 'console.input("Pick (number=logs, Nd=restart, q=quit): ")' in src


def test_units_still_send_stderr_to_journal() -> None:
    # The premise of the above: if this changes, revisit the rule.
    for unit in ("spatium-console.service", "spatium-console@.service"):
        assert "StandardError=journal" in (UNITS / unit).read_text()
