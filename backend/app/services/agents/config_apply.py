"""Ingest the config-apply verdict agents report on every heartbeat (#882).

Three agents (DNS, DHCP, looking-glass) report the same structure on the
same field, and three heartbeat handlers persist it onto three tables with
the same four columns. One function so the semantics cannot drift apart —
in particular the "only overwrite on a real report" rule, which is what
stops a pre-#882 agent (which sends no ``config`` at all) from silently
clearing a genuine failure recorded by a newer one.

The counterpart lives in each agent's ``config_apply.py``; the status
vocabulary is shared and must stay in sync.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import Any, Literal, Protocol

import structlog

from app.services.agents.container_oom import ContainerOomKill

logger = structlog.get_logger(__name__)

STATUS_OK = "ok"
STATUS_REVERTED = "reverted"
STATUS_REVERT_FAILED = "revert_failed"
STATUS_NO_PREVIOUS = "no_previous"

VALID_STATUSES = frozenset({STATUS_OK, STATUS_REVERTED, STATUS_REVERT_FAILED, STATUS_NO_PREVIOUS})

#: Statuses meaning "this server is NOT running the config we hold". Every
#: read surface — the alert rule, the server-list chip, the MCP tool —
#: filters on this set rather than re-listing the strings.
FAILED_STATUSES = frozenset({STATUS_REVERTED, STATUS_REVERT_FAILED, STATUS_NO_PREVIOUS})

# An agent that applied a bundle but had some zones refused by its daemon
# (PowerDNS takes zones one at a time) reports ``reverted`` with an error that
# starts with this prefix, since there is no "partial" status. Nothing was
# rolled back and every other zone is served, so the alert must not say it
# was. Mirrors the DNS agent's ``sync.PARTIAL_APPLY_PREFIX``.
PARTIAL_APPLY_PREFIX = "partial apply: "


def is_partial_apply(status: str | None, error: str | None) -> bool:
    """True for a ``reverted`` verdict that is really a partial apply."""
    return status == STATUS_REVERTED and (error or "").startswith(PARTIAL_APPLY_PREFIX)


def held_zone_state(
    status: str | None, error: str | None, zone_name: str
) -> Literal["last_good", "not_served", "unknown"] | None:
    """What a BIND9 server's partial apply says of ``zone_name``: held on its
    last good copy, or not served at all, else None (#6242).

    Reads the DNS agent's ``sync._partial_apply_error``, which names each held
    zone with its reason and one of the two outcomes. An error cut at its
    length limit (it ends with "…") names fewer zones, so one it does not
    name is ``unknown``, not "not held".
    """
    if not is_partial_apply(status, error):
        return None
    zone = re.escape(zone_name.rstrip("."))
    found = re.search(
        rf"(?:: |; ){zone}\.?(?: \(view [^)]*\))?: .*?"
        r"\((still served from its last good copy|not served)\)",
        error or "",
        re.IGNORECASE,
    )
    if found is None:
        return "unknown" if (error or "").endswith("…") else None
    return "not_served" if found.group(1) == "not served" else "last_good"


#: Severity per status. A revert is a warning: the daemon is healthy and
#: serving, just not what was asked for. The other two are critical —
#: ``revert_failed`` means the fallback ALSO failed, and ``no_previous``
#: means there was never a working config to fall back to, so the service
#: may not be answering at all.
SEVERITY_BY_STATUS = {
    STATUS_REVERTED: "warning",
    STATUS_REVERT_FAILED: "critical",
    STATUS_NO_PREVIOUS: "critical",
}

# Bounds mirroring the columns. The agent already truncates, but the
# heartbeat is an authenticated-agent-supplied payload and a compromised or
# simply buggy agent must not be able to write past the column width.
_MAX_ERROR = 2000
_MAX_ETAG = 128
_MAX_STATUS = 20


#: ``reason`` values a DNS agent sends on a verdict about a death during an
#: apply (#3552), mirrored from the agent's ``config_apply``. ``oom``: the agent
#: has evidence the container's OOM killer did it. ``daemon_died``: it does not
#: know what did, and the kubelet may (a group kill took the agent with the
#: daemon, so the agent saw nothing). Absent: not a death verdict, or an older
#: agent. None of them means "not out of memory".
REASON_OOM = "oom"
REASON_DAEMON_DIED = "daemon_died"


def format_oom_error(limit: int | str | None, detail: str | None) -> str:
    """The operator-facing text for an OOM-killed apply, with the agent's own
    detail appended. Stored in ``config_apply_error`` so the chip, banner,
    alert and MCP tool all say it without a column per surface. ``limit`` is
    bytes from the agent's cgroup, or the kubelet's own spelling (``"2Gi"``)."""
    text: str | None = None
    if isinstance(limit, str):
        text = limit.strip()[:32] or None
    elif isinstance(limit, int) and not isinstance(limit, bool) and limit > 0:
        gib = limit / (1 << 30)
        text = f"{gib:g} GiB" if gib >= 1 else f"{limit // (1 << 20)} MiB"
    if text:
        head = f"out of memory while applying config (limit {text})"
    else:
        head = "out of memory while applying config"
    return f"{head}: {detail}" if detail else head


class _HasConfigApplyColumns(Protocol):
    config_apply_status: str | None
    config_apply_error: str | None
    config_failed_etag: str | None
    config_apply_at: datetime | None


def forget_stale_ok(server: _HasConfigApplyColumns) -> bool:
    """A new agent process no longer inherits its predecessor's ``ok`` (#4139).

    ``ok`` is the previous process's word about the config IT applied. A
    restarted agent has applied nothing yet, and the control plane only hears
    its verdict on a heartbeat up to a heartbeat interval later; until then
    the row would read converged even when the restart then fails to apply.
    NULL is the convention for "nothing current to say" (UNKNOWN, #882): no
    chip, no alert. Only ``ok`` is retired; a failure verdict stays until the
    new process replaces it with its own. Returns whether it wrote.
    """
    if server.config_apply_status != STATUS_OK:
        return False
    server.config_apply_status = None
    server.config_apply_error = None
    server.config_failed_etag = None
    server.config_apply_at = None
    return True


def _clip(value: Any, limit: int) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    return text[:limit]


def apply_reported_status(
    server: _HasConfigApplyColumns,
    reported: dict[str, Any] | None,
    *,
    agent_kind: str,
    server_id: str,
    container_oom: ContainerOomKill | None = None,
) -> None:
    """Persist ``reported`` onto ``server``'s config-apply columns.

    ``container_oom``: the kubelet's current OOM kill of the server's
    container (#3552), when there is one. It names a ``daemon_died`` verdict
    out of memory: that verdict is about the previous process's end, and the
    container's last termination IS that end.

    ``reported`` is the heartbeat's ``config`` field. Three shapes matter
    and are handled differently:

    * **absent / empty** — a pre-#882 agent, which sends ``{}`` or nothing.
      Leave every column untouched. Writing ``ok`` here would be a
      fabrication, and NULLing the columns would erase a real failure that
      a newer agent had reported before a downgrade.
    * **an unrecognised status** — a newer agent than this control plane, or
      a corrupt payload. Log and leave the columns alone, for the same
      reason: guessing is worse than admitting we do not know.
    * **a known status** — write all four columns together, so a stale
      ``config_apply_error`` can never outlive the failure it described.
    """
    if not reported or not isinstance(reported, dict):
        return

    status = _clip(reported.get("status"), _MAX_STATUS)
    if status is None:
        return
    if status not in VALID_STATUSES:
        logger.warning(
            "agent_config_apply_unknown_status",
            agent_kind=agent_kind,
            server_id=server_id,
            status=status,
        )
        return

    # ``ok`` with no etag is not a verdict: it is an agent's pre-first-apply
    # placeholder (#2258) -- nothing has been applied, so nothing converged.
    # Storing it would paint a green chip on a server whose /config fetch may
    # never succeed, and undo the NULL a server move resets to (#934). Older
    # agents in the field still send it. NULL stays UNKNOWN (#882).
    if status == STATUS_OK and not _clip(reported.get("etag"), _MAX_ETAG):
        return

    previous = server.config_apply_status
    server.config_apply_status = status
    # Cleared as a group on ``ok``: the error and the failed etag describe a
    # failure that is over, and a chip tooltip showing last week's
    # named-checkconf output next to a green status is worse than showing
    # nothing.
    if status == STATUS_OK:
        server.config_apply_error = None
        server.config_failed_etag = None
    else:
        error = _clip(reported.get("error"), _MAX_ERROR)
        reason = _clip(reported.get("reason"), 16)
        if reason == REASON_OOM:
            raw_limit = reported.get("memory_limit_bytes")
            limit = (
                raw_limit
                if isinstance(raw_limit, int) and not isinstance(raw_limit, bool)
                else None
            )
            error = _clip(format_oom_error(limit, error), _MAX_ERROR)
        elif reason == REASON_DAEMON_DIED and container_oom is not None:
            error = _clip(format_oom_error(container_oom.memory_limit, error), _MAX_ERROR)
        server.config_apply_error = error
        server.config_failed_etag = _clip(reported.get("failed_etag"), _MAX_ETAG)
    server.config_apply_at = datetime.now(UTC)

    if status != previous:
        log = logger.warning if status in FAILED_STATUSES else logger.info
        log(
            "agent_config_apply_status_changed",
            agent_kind=agent_kind,
            server_id=server_id,
            status=status,
            previous=previous,
            failed_etag=server.config_failed_etag,
            phase=_clip(reported.get("phase"), 32),
        )
