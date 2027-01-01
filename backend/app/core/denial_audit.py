"""One place that writes the ``denied`` audit row for a handler-level 403 (#3644).

A router-level gate (``require_permission`` and friends) writes a ``denied``
audit row before it raises. A refusal decided inside a handler (``if not
user_has_permission(...): raise HTTPException(403)``) used to write nothing,
so the same probe was visible or invisible depending on where the check
happened to live. Rather than editing every such site, the 403
``HTTPException`` handler registered in :func:`app.main.create_app` calls
:func:`audit_unrecorded_denial`, which writes the row when

* the caller was authenticated (:func:`remember_caller`, called by the bearer
  authentication, took a snapshot of who they are), and
* no denial row was already written for this request
  (:func:`note_denial_audited`, called by every recorder that writes one).

A 403 raised while authenticating (disabled account, password change
required) has no snapshot yet, so it is not audited here.

The row is written in a session of its own: the request's transaction is
rolled back by the time a handler's exception reaches the handler.
Best-effort: a failure to audit never changes the 403.

The agent and supervisor endpoints have no signed-in caller. They raise
:class:`AgentAuthRefused` when they turn a credential away, and the same
handler calls :func:`audit_agent_refusal`. Anyone can send those requests, and
an agent with a stale token retries for ever, so repeats are folded: one row
per caller address, agent kind, reason and (when the credential proved it)
server in each :data:`AGENT_REFUSAL_WINDOW_S`, and at most
:data:`AGENT_REFUSAL_MAX_ROWS` rows per window in one api process. The next
row for the same caller says how many were folded. The presented key or token
is never stored.

The answer does not wait on the database: a row is written one at a time per
process, and a request waits at most :data:`AGENT_REFUSAL_WRITE_WAIT_S` for
it. A database that does not answer, or a transaction holding the audit-chain
lock, therefore neither delays the agent nor takes the pool's connections.
"""

from __future__ import annotations

import asyncio
import re
from collections.abc import Mapping
from contextvars import ContextVar
from dataclasses import dataclass, field
from time import monotonic
from typing import Any

import structlog
from fastapi import HTTPException, Request

from app.core.auth_throttle import login_throttle_key
from app.core.line_text import clip
from app.core.request_meta import clean_user_agent, get_trusted_client_ip
from app.db import AsyncSessionLocal, get_db
from app.models.audit import AuditLog

logger = structlog.get_logger(__name__)

# A ContextVar rather than ``request.state``: the step-up helper writes its
# own denied row and has no request to hand. Reset by ``remember_caller`` at
# the start of every authenticated request.
_denial_audited: ContextVar[bool] = ContextVar("denial_audited", default=False)

_CALLER_KEY = "audit_caller"


def remember_caller(request: Request, user: Any) -> None:
    """Snapshot who the caller is, as plain values: by the time a 403 reaches
    the handler the request's session is rolled back and ``user`` is expired."""
    _denial_audited.set(False)
    request.state.__setattr__(
        _CALLER_KEY,
        {
            "user_id": user.id,
            "user_display_name": user.display_name,
            "auth_source": getattr(user, "auth_source", "local") or "local",
        },
    )


def note_denial_audited() -> None:
    """Record that a ``denied`` row was written for this request, so the 403
    handler does not write a second one."""
    _denial_audited.set(True)


async def audit_unrecorded_denial(request: Request, detail: Any) -> None:
    """Write the ``denied`` row for a handler-level 403 that has none."""
    caller = getattr(request.state, _CALLER_KEY, None)
    if caller is None or _denial_audited.get():
        return
    _denial_audited.set(True)
    method = request.method.upper()
    path = request.url.path
    row = AuditLog(
        user_id=caller["user_id"],
        user_display_name=caller["user_display_name"],
        auth_source=caller["auth_source"],
        source_ip=get_trusted_client_ip(request),
        user_agent=clean_user_agent(request.headers.get("user-agent")),
        action=_action(request),
        resource_type="endpoint",
        resource_id=path,
        resource_display=f"{method} {path}",
        result="denied",
        error_detail=str(detail)[:500],
    )
    await _write(request, row, "permission_audit_write_failed")


async def _write(request: Request, row: AuditLog, failed_event: str) -> None:
    """Commit ``row`` in a session of its own. Never raises."""
    try:
        override = request.app.dependency_overrides.get(get_db)
        if override is not None:
            # Tests substitute one shared session; use it as the dependency would.
            gen = override()
            db = await gen.__anext__()
            try:
                db.add(row)
                await db.commit()
            finally:
                await gen.aclose()
        else:
            async with AsyncSessionLocal() as db:
                db.add(row)
                await db.commit()
    except Exception as exc:  # noqa: BLE001 — never let the audit change the answer
        logger.warning(failed_event, error=str(exc))


# ── Agent and supervisor credentials ────────────────────────────────────

AGENT_REFUSAL_WINDOW_S = 900
AGENT_REFUSAL_MAX_ROWS = 100
AGENT_REFUSAL_WRITE_WAIT_S = 1.0

# A refused agent request's path is free text: the row keeps only what a route
# and an id are made of, and not much of it.
_AGENT_PATH_OTHER = re.compile(r"[^A-Za-z0-9/.:~_-]")
_AGENT_PATH_MAX = 200

_RESOURCE_TYPES = {
    "dns": "dns_server",
    "dhcp": "dhcp_server",
    "looking_glass": "looking_glass_collector",
    "supervisor": "appliance",
}


class AgentAuthRefused(HTTPException):
    """An agent or supervisor credential was turned away.

    The response is the plain ``HTTPException``'s. ``subject_id`` is the
    server the request named; ``proven`` says the credential showed the
    caller really holds that identity, so it may tell rows apart (an id the
    caller merely typed must not).
    """

    def __init__(
        self,
        status_code: int,
        detail: Any,
        *,
        agent: str,
        reason: str,
        headers: Mapping[str, str] | None = None,
        subject_id: object = None,
        proven: bool = False,
    ) -> None:
        super().__init__(
            status_code=status_code,
            detail=detail,
            headers=None if headers is None else dict(headers),
        )
        self.agent = agent
        self.reason = reason
        self.subject_id = str(subject_id) if subject_id is not None else None
        self.proven = proven


@dataclass
class _Refusals:
    """What this process has recorded in the current window."""

    #: key -> [when its last row was written, refusals folded since]
    seen: dict[tuple[str, str, str, str | None], list[float]] = field(default_factory=dict)
    window_start: float = 0.0
    rows: int = 0
    #: One write at a time, so refusals hold one pooled connection at most.
    write_lock: asyncio.Lock = field(default_factory=asyncio.Lock)


_refusals = _Refusals()
#: Writes a request stopped waiting for, held so they are not collected.
_pending_writes: set[asyncio.Task[None]] = set()


def reset_agent_refusals() -> None:
    """Forget what has been recorded (tests)."""
    global _refusals
    _refusals = _Refusals()


def _claim_refusal_row(key: tuple[str, str, str, str | None]) -> int | None:
    """None to fold this refusal into an earlier row, else how many were
    folded since the last row for ``key``."""
    now = monotonic()
    entry = _refusals.seen.get(key)
    if entry is not None and now - entry[0] < AGENT_REFUSAL_WINDOW_S:
        entry[1] += 1
        return None
    if now - _refusals.window_start >= AGENT_REFUSAL_WINDOW_S:
        _refusals.window_start = now
        _refusals.rows = 0
        _refusals.seen = {
            k: v for k, v in _refusals.seen.items() if now - v[0] < 2 * AGENT_REFUSAL_WINDOW_S
        }
    if _refusals.rows >= AGENT_REFUSAL_MAX_ROWS:
        if entry is not None:
            entry[1] += 1
        return None
    _refusals.rows += 1
    if _refusals.rows == AGENT_REFUSAL_MAX_ROWS:
        logger.warning("agent_auth_refusal_rows_capped", window_seconds=AGENT_REFUSAL_WINDOW_S)
    folded = int(entry[1]) if entry is not None else 0
    _refusals.seen[key] = [now, 0]
    return folded


async def _write_in_turn(lock: asyncio.Lock, request: Request, row: AuditLog) -> None:
    async with lock:
        await _write(request, row, "agent_auth_audit_write_failed")


async def audit_agent_refusal(request: Request, exc: AgentAuthRefused) -> None:
    """Write the ``denied`` row for a refused agent credential, unless it
    repeats one already written."""
    ip = get_trusted_client_ip(request)
    key = (
        exc.agent,
        login_throttle_key(ip) if ip else "unknown",
        exc.reason,
        exc.subject_id if exc.proven else None,
    )
    folded = _claim_refusal_row(key)
    if folded is None:
        return
    method = request.method.upper()
    new_value: dict[str, Any] = {"reason": exc.reason, "status": exc.status_code}
    if folded:
        new_value["earlier_refusals_not_recorded"] = folded
    row = AuditLog(
        user_display_name=f"system:{exc.agent.replace('_', '-')}-agent",
        auth_source="system",
        source_ip=ip,
        user_agent=clean_user_agent(request.headers.get("user-agent")),
        action=f"{exc.agent}.agent.auth_refused",
        resource_type=_RESOURCE_TYPES[exc.agent],
        resource_id=exc.subject_id or "unknown",
        resource_display=f"{method} {_agent_path(request.url.path)}",
        new_value=new_value,
        result="denied",
    )
    task = asyncio.create_task(_write_in_turn(_refusals.write_lock, request, row))
    _pending_writes.add(task)
    task.add_done_callback(_pending_writes.discard)
    # ``wait`` leaves the task running when the time is up.
    await asyncio.wait({task}, timeout=AGENT_REFUSAL_WRITE_WAIT_S)


def _agent_path(path: str) -> str:
    return clip(_AGENT_PATH_OTHER.sub("_", path), _AGENT_PATH_MAX)


def _action(request: Request) -> str:
    from app.core.permissions import method_action_for_request  # noqa: PLC0415

    return method_action_for_request(request)
