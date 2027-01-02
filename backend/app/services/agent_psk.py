"""Changing an agent pre-shared key without stranding agents (#4738).

``DNS_AGENT_KEY`` / ``DHCP_AGENT_KEY`` / ``LG_AGENT_KEY`` are environment
variables, of the control plane and of every agent. Nothing here changes them:
an operator does. What this adds is an **overlap** the operator opens before
changing the control plane's value:

* opening stores the sha256 of the current key (never the key);
* ``/register`` then accepts the new environment value and the stored one;
* agents report a fingerprint of the key they are configured with, so the
  operator can see who has moved;
* ending the overlap is refused while an agent has not, unless forced.

Without an open overlap a changed key stops the old one at once, which is how
a disclosed key is replaced. An agent only presents its key to register; a
registered agent keeps its own token, so one that never moved fails at its
next registration and not when the overlap ends.

No key, hash or fingerprint is returned by the API or written to the audit log
or the logs.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re
from dataclasses import dataclass
from datetime import datetime
from typing import Literal

import structlog
from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.denial_audit import AgentAuthRefused
from app.db import AsyncSessionLocal
from app.models.agent_psk import AgentPskOverlap
from app.models.bgp_looking_glass import LookingGlassCollector
from app.models.dhcp import DHCPServer
from app.models.dns import DNSServer

logger = structlog.get_logger(__name__)

AgentKind = Literal["dns", "dhcp", "lg"]
KINDS: tuple[AgentKind, ...] = ("dns", "dhcp", "lg")
ENV_VARS: dict[str, str] = {
    "dns": "DNS_AGENT_KEY",
    "dhcp": "DHCP_AGENT_KEY",
    "lg": "LG_AGENT_KEY",
}

#: Sent by an agent on its heartbeat. Mirrored in each agent package.
AGENT_KEY_ID_HEADER = "X-Spatium-Agent-Key-Id"
_KEY_ID_RE = re.compile(r"[0-9a-f]{16}\Z")

KeyState = Literal["current", "previous", "other", "unknown"]


class OverlapRefused(Exception):
    """The request cannot run in the current state (409)."""


def _bytes(key: str) -> bytes:
    return key.encode("utf-8", "surrogateescape")


def key_hash(key: str) -> str:
    return hashlib.sha256(_bytes(key)).hexdigest()


def key_id(key: str) -> str:
    """A short fingerprint of a key. The agents compute the same one."""
    return hashlib.sha256(b"spatiumddi-agent-key-id\x00" + _bytes(key)).hexdigest()[:16]


def reported_key_id(header: str | None) -> str | None:
    """The heartbeat header, if it is one an agent could have sent."""
    return header if header and _KEY_ID_RE.match(header) else None


def configured_key(kind: str) -> str:
    return os.environ.get(ENV_VARS[kind], "")


async def require_bootstrap_key(db: AsyncSession, kind: AgentKind, presented: str | None) -> str:
    """The registration gate: the configured key, or the previous one while
    an overlap is open. Returns the accepted key."""
    expected = configured_key(kind)
    if not expected:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"{ENV_VARS[kind]} is not configured on the control plane",
        )
    if presented:
        # Compare BYTES: hmac.compare_digest raises TypeError on a str with
        # non-ASCII characters, so any client that sent one (fuzz: '\x80')
        # got a 500 out of the auth gate instead of the 401 a wrong key is.
        if hmac.compare_digest(_bytes(presented), _bytes(expected)):
            return presented
        overlap = await db.get(AgentPskOverlap, kind)
        if overlap is not None and hmac.compare_digest(
            key_hash(presented), overlap.previous_key_hash
        ):
            return presented
    raise AgentAuthRefused(
        401,
        "Invalid bootstrap key",
        agent="looking_glass" if kind == "lg" else kind,
        reason="bad_bootstrap_key",
    )


@dataclass(frozen=True)
class AgentKeyStatus:
    id: str
    name: str
    key_state: KeyState
    last_seen_at: datetime | None


@dataclass(frozen=True)
class KindStatus:
    kind: AgentKind
    configured: bool
    overlap_open: bool
    #: While open: whether the key has been changed from the one stored, as
    #: seen by this api process or by any other.
    key_changed: bool
    opened_at: datetime | None
    opened_by: str | None
    agents: list[AgentKeyStatus]


async def _registered_agents(
    db: AsyncSession, kind: AgentKind
) -> list[tuple[str, str, str | None, datetime | None]]:
    """``(id, name, agent_key_id, last_seen)`` of every registered agent."""
    if kind == "dns":
        stmt = select(
            DNSServer.id, DNSServer.name, DNSServer.agent_key_id, DNSServer.last_seen_at
        ).where(DNSServer.agent_id.is_not(None), DNSServer.removing_at.is_(None))
    elif kind == "dhcp":
        stmt = select(
            DHCPServer.id, DHCPServer.name, DHCPServer.agent_key_id, DHCPServer.agent_last_seen
        ).where(DHCPServer.agent_registered.is_(True))
    else:
        stmt = select(
            LookingGlassCollector.id,
            LookingGlassCollector.name,
            LookingGlassCollector.agent_key_id,
            LookingGlassCollector.last_seen_at,
        ).where(LookingGlassCollector.agent_registered.is_(True))
    rows = (await db.execute(stmt)).all()
    return sorted(((str(r[0]), r[1], r[2], r[3]) for r in rows), key=lambda r: (r[1], r[0]))


async def kind_status(db: AsyncSession, kind: AgentKind) -> KindStatus:
    expected = configured_key(kind)
    overlap = await db.get(AgentPskOverlap, kind)
    changed_to = overlap.new_key_id if overlap else None
    current = changed_to or (key_id(expected) if expected else None)
    agents: list[AgentKeyStatus] = []
    for agent_id, name, reported, seen in await _registered_agents(db, kind):
        state: KeyState
        if reported is None:
            state = "unknown"
        elif reported == current:
            state = "current"
        elif overlap is not None and reported == overlap.previous_key_id:
            state = "previous"
        else:
            state = "other"
        agents.append(AgentKeyStatus(agent_id, name, state, seen))
    return KindStatus(
        kind=kind,
        configured=bool(expected),
        overlap_open=overlap is not None,
        key_changed=overlap is not None
        and (changed_to is not None or overlap.previous_key_hash != key_hash(expected)),
        opened_at=overlap.opened_at if overlap else None,
        opened_by=overlap.opened_by if overlap else None,
        agents=agents,
    )


async def note_configured_keys(db: AsyncSession) -> None:
    """Record on each open overlap that this process has a new key. Caller
    commits.

    A changed variable reaches a process only when it starts, and replicas
    restart one at a time. Without this, a replica that still has the previous
    key would take the change for not made, end it without looking at the
    agents, and leave the ones on the previous key refused by every restarted
    replica.
    """
    for overlap in (await db.execute(select(AgentPskOverlap))).scalars().all():
        expected = configured_key(overlap.kind)
        if expected and key_hash(expected) != overlap.previous_key_hash:
            overlap.new_key_id = key_id(expected)


async def note_configured_keys_at_startup() -> None:
    try:
        async with AsyncSessionLocal() as db:
            await note_configured_keys(db)
            await db.commit()
    except Exception as exc:  # noqa: BLE001 — must not stop the api starting
        logger.warning("agent_key_overlap_note_failed", error=str(exc))


async def open_overlap(db: AsyncSession, kind: AgentKind, opened_by: str) -> None:
    """Remember the configured key. Call BEFORE changing it. Caller commits."""
    expected = configured_key(kind)
    if not expected:
        raise OverlapRefused(f"{ENV_VARS[kind]} is not configured on the control plane.")
    already = (
        f"An overlap for {ENV_VARS[kind]} is already open. End it before opening another: "
        "only one previous key is accepted."
    )
    if await db.get(AgentPskOverlap, kind) is not None:
        raise OverlapRefused(already)
    db.add(
        AgentPskOverlap(
            kind=kind,
            previous_key_hash=key_hash(expected),
            previous_key_id=key_id(expected),
            opened_by=opened_by[:255],
        )
    )
    try:
        await db.flush()
    except IntegrityError as exc:
        await db.rollback()
        raise OverlapRefused(already) from exc


async def end_overlap(db: AsyncSession, kind: AgentKind, *, force: bool) -> list[str]:
    """Stop accepting the previous key. Returns the names of the agents that
    were not on the current key (only non-empty when forced). Caller commits.

    While the configured key is still the stored one, ending only cancels the
    overlap and nobody can be left behind.
    """
    overlap = (
        await db.execute(
            select(AgentPskOverlap).where(AgentPskOverlap.kind == kind).with_for_update()
        )
    ).scalar_one_or_none()
    if overlap is None:
        raise OverlapRefused(f"No overlap for {ENV_VARS[kind]} is open.")
    state = await kind_status(db, kind)
    behind = [a.name for a in state.agents if a.key_state != "current"] if state.key_changed else []
    if behind and not force:
        shown = ", ".join(behind[:10]) + (f" and {len(behind) - 10} more" if behind[10:] else "")
        raise OverlapRefused(
            f"{len(behind)} agent(s) have not reported the current {ENV_VARS[kind]}: {shown}. "
            "Give them the new key and restart them, or force the end of the overlap. "
            "If the api is still restarting, wait for it to finish."
        )
    await db.delete(overlap)
    return behind
