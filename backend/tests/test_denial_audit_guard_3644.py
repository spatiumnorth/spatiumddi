"""Guard for #3644: a handler-level 403 must leave exactly one ``denied`` row.

The central 403 handler in ``app.main`` writes the row unless the code already
did (``note_denial_audited()``). Two ways to break that, both pinned here:

* the handler is unregistered -> handler-level refusals go unaudited;
* new code writes its own ``denied`` or ``forbidden`` AuditLog without
  ``note_denial_audited()`` -> the handler writes a second row for the same
  refusal (#6386).
"""

from __future__ import annotations

import ast
from pathlib import Path

from starlette.exceptions import HTTPException as StarletteHTTPException

from app.main import app

APP_DIR = Path(__file__).resolve().parents[1] / "app"

# Functions that write a refusal row and can never get a second one from the
# central handler. "path under app/:function".
_NOT_DOUBLED = {
    "services/dns/ddns.py:_name_or_generated",  # DDNS name conflict: no HTTP request
    "api/v1/auth/router.py:_revoke_reused_family",  # answers 401
    "api/v1/auth/router.py:_complete_enrol_reauth",  # MFA enrol outcome, not a 403
    # No signed-in caller (the pairing code is the credential), so the handler
    # has nobody to write a row about.
    "api/v1/appliance/supervisor.py:supervisor_register",
}

# The two result words a refusal row carries.
_REFUSALS = {"denied", "forbidden"}


def _writes_refusal(node: ast.AST) -> bool:
    """``AuditLog(result="denied"|"forbidden")``, or the same ``result=`` handed
    to a helper that builds the row."""
    if not isinstance(node, ast.Call):
        return False
    return any(
        kw.arg == "result"
        and any(isinstance(n, ast.Constant) and n.value in _REFUSALS for n in ast.walk(kw.value))
        for kw in node.keywords
    )


def _calls_note(fn: ast.AST) -> bool:
    return any(
        isinstance(n, ast.Call)
        and (
            getattr(n.func, "id", None) == "note_denial_audited"
            or getattr(n.func, "attr", None) == "note_denial_audited"
        )
        for n in ast.walk(fn)
    )


def test_http_exception_handler_is_registered() -> None:
    handler = app.exception_handlers.get(StarletteHTTPException)
    assert handler is not None, "no StarletteHTTPException handler: handler-level 403s unaudited"
    assert handler.__name__ == "_http_exception_audited", handler


def test_every_refusal_row_writer_marks_the_request_audited() -> None:
    offenders: list[str] = []
    for path in sorted(APP_DIR.rglob("*.py")):
        rel = path.relative_to(APP_DIR).as_posix()
        if rel == "core/denial_audit.py":
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"))
        functions = [
            n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
        ]
        # Helpers in this module that call it for whoever builds rows with them.
        noting = {fn.name for fn in functions if _calls_note(fn)}
        for fn in functions:
            if fn.name in noting or f"{rel}:{fn.name}" in _NOT_DOUBLED:
                continue
            for node in ast.walk(fn):
                if _writes_refusal(node) and getattr(node.func, "id", None) not in noting:
                    offenders.append(f"app/{rel}:{node.lineno} in {fn.name}()")
    assert not offenders, (
        "These write a refusal row without note_denial_audited(); a 403 raised after "
        "them gets a second row from the central handler (app.core.denial_audit):\n  "
        + "\n  ".join(offenders)
    )
