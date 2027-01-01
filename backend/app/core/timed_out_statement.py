"""What a statement that ran into ``command_timeout`` was about.

The request's answer to a timeout can then say what it waited for
(``services.dhcp_import.runs``, ``services.dns.zone_delete_hold``) instead of
calling every timeout a failing database.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy import event
from sqlalchemy.engine import Engine


@event.listens_for(Engine, "handle_error")
def _note_timed_out_statement(context: Any) -> None:
    """Keep what a timed-out statement was about, so that a change which waited
    on some other row is not told what it did not wait on. Runs on errors
    only."""
    if isinstance(context.original_exception, TimeoutError):
        context.original_exception.statement_values = repr(context.parameters)
