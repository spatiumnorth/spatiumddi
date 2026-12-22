"""Every IPAM / DNS / DHCP update audit row records old values through the
shared helper (#883).

A handler that writes its own ``old_value`` records whichever fields its author
thought of, and a later undo can put back only those. This reads the source of
every ``action="update"`` audit write in those routers: it must spread
``audit_diff`` / ``audit_row_diff`` (or be built by ``_audit_row_update``), or be
listed below with the reason its hand-written values are whole.
"""

from __future__ import annotations

import ast
from pathlib import Path

API = Path(__file__).resolve().parents[1] / "app" / "api" / "v1"

# IPAM rows are compared column by column: a hand-built ``before`` handed to
# ``audit_diff`` is exactly the partial list this guards against.
_HELPERS = {
    "ipam": {"audit_row_diff"},
    "dns": {"audit_diff", "audit_row_diff"},
    "dhcp": {"audit_diff", "audit_row_diff"},
}
# A function that builds the kwargs itself, so ``**name(...)`` of it counts too.
_WRAPPERS = {"_server_audit_kwargs", "_audit_kwargs"}
_AUDIT_CALLS = {"AuditLog", "_audit", "write_audit"}

_STATUS_ONLY = "a status transition: the status is the only column it sets"
# Not on the undo plan's list of types; an undo of these is not offered.
_NO_UNDO = "records no restorable old values; no undo is planned for this type"

# (file, enclosing function) -> why it may write its values by hand.
ALLOWED: dict[tuple[str, str], str] = {
    ("ipam/router.py", "deprecate_stale_ips"): _STATUS_ONLY,
    ("ipam/router.py", "delete_address"): _STATUS_ONLY,
    ("ipam/router.py", "_bulk_delete_addresses_impl"): _STATUS_ONLY,
    ("ipam/templates_router.py", "update_template"): _NO_UNDO,
    ("dns/router.py", "update_record"): "the icon-only branch: one column, old and new",
    ("dns/router.py", "replace_zone_update_acl"): "the whole ACL, old and new",
    ("dns/blocklist_router.py", "update_blocklist"): _NO_UNDO,
    ("dns/blocklist_router.py", "edit_blocklist"): _NO_UNDO,
    ("dns/blocklist_router.py", "update_assignments"): _NO_UNDO,
    ("dns/blocklist_router.py", "update_entry"): _NO_UNDO,
    ("dns/blocklist_router.py", "update_exception"): _NO_UNDO,
    ("dns/content_filter_router.py", "set_feed"): _NO_UNDO,
    ("dns/content_filter_router.py", "set_selection"): _NO_UNDO,
    ("dhcp/phone_profiles.py", "replace_scope_attachments"): _NO_UNDO,
}


def _name(node: ast.expr) -> str:
    return getattr(node, "attr", None) or getattr(node, "id", "")


def _is_update(call: ast.Call) -> bool:
    values = [k.value for k in call.keywords if k.arg == "action"]
    values += call.args[1:2] if _name(call.func) == "_audit" else []
    return any(isinstance(v, ast.Constant) and v.value == "update" for v in values)


def _uses_helper(call: ast.Call, helpers: set[str], diffs: set[str]) -> bool:
    for kw in call.keywords:
        if kw.arg is not None:
            continue
        value = kw.value
        if isinstance(value, ast.Call) and _name(value.func) in helpers | _WRAPPERS:
            return True
        if isinstance(value, ast.Name) and value.id in diffs:
            return True
    return False


def _partial_writes(source: str, helpers: set[str]) -> list[str]:
    """Names of the functions holding an update audit write without a helper."""
    found: list[str] = []
    for func in ast.walk(ast.parse(source)):
        if not isinstance(func, ast.FunctionDef | ast.AsyncFunctionDef):
            continue
        # ``diff = audit_row_diff(...)`` then ``**diff``.
        diffs = {
            t.id
            for node in ast.walk(func)
            if isinstance(node, ast.Assign)
            and isinstance(node.value, ast.Call)
            and _name(node.value.func) in helpers
            for t in node.targets
            if isinstance(t, ast.Name)
        }
        for node in ast.walk(func):
            if (
                isinstance(node, ast.Call)
                and _name(node.func) in _AUDIT_CALLS
                and _is_update(node)
                and not _uses_helper(node, helpers, diffs)
            ):
                found.append(func.name)
    return found


def test_update_handlers_record_old_values_through_the_helper() -> None:
    offenders: set[tuple[str, str]] = set()
    for area, helpers in _HELPERS.items():
        for path in sorted((API / area).glob("*.py")):
            rel = f"{area}/{path.name}"
            offenders.update((rel, fn) for fn in _partial_writes(path.read_text(), helpers))
    new = sorted(offenders - set(ALLOWED))
    assert not new, (
        "These write an update audit row by hand; use audit_row_diff / audit_diff "
        f"(app/core/update_nulls.py) so it can be undone, or add them to ALLOWED: {new}"
    )
    stale = sorted(set(ALLOWED) - offenders)
    assert not stale, f"ALLOWED entries that no longer apply: {stale}"


def test_guard_catches_a_partial_old_value() -> None:
    source = """
async def update_thing(user, db, row, body):
    old = {"name": row.name}
    db.add(_audit(user, "update", "subnet", "1", "x", old_value=old))

async def update_other(user, db, row, body):
    write_audit(db, action="update", old_value={"name": row.name})

async def fine(user, db, row, before):
    diff = audit_row_diff(before, row)
    db.add(_audit(user, "update", "subnet", "1", "x", **diff))
    write_audit(db, action="update", **audit_row_diff(before, row))
"""
    assert _partial_writes(source, {"audit_row_diff"}) == ["update_thing", "update_other"]
