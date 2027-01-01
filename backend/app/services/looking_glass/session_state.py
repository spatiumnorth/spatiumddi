"""What is known about a Looking Glass session right now (#6995).

A collector is the only one that sees a session. ``BGPLGPeer.session_state``
is what it sent last, and stays so. When the collector falls silent, or is
switched off, nobody sees the session any more: it is ``unknown``, not up and
not down. Everything that says how a session stands asks here.
"""

from __future__ import annotations

import uuid

from sqlalchemy import ColumnElement, and_, case

from app.models.bgp_looking_glass import BGPLGPeer, LookingGlassCollector

SESSION_UNKNOWN = "unknown"


def collector_reports(collector: LookingGlassCollector) -> bool:
    """Does this collector see its sessions?

    One that is switched off goes on sending heartbeats, but holds no session.
    """
    return collector.enabled and collector.status == "active"


def current_session_state(peer: BGPLGPeer, collector: LookingGlassCollector) -> str:
    return peer.session_state if collector_reports(collector) else SESSION_UNKNOWN


def current_session_state_sql() -> ColumnElement[str]:
    """``current_session_state`` for a query that joins the peer's collector."""
    reports = and_(
        LookingGlassCollector.enabled.is_(True), LookingGlassCollector.status == "active"
    )
    return case((reports, BGPLGPeer.session_state), else_=SESSION_UNKNOWN)


def last_reported_state(peer: BGPLGPeer, collector: LookingGlassCollector) -> str | None:
    """What the collector said last. ``None``: it has not reported since the
    peer was made or moved to it, and the state in the row is nobody's word."""
    if collector.last_seen_at is None or collector.last_seen_at < peer.created_at:
        return None
    return None if peer.session_state == SESSION_UNKNOWN else peer.session_state


def lost_collector_subject_id(collector_id: uuid.UUID) -> str:
    """Subject of the ``bgp_lg_session_down`` alert that a lost collector raises.

    Its subject type is ``bgp_lg_peer``, as for one session: a forward target
    narrowed to that type goes on receiving.
    """
    return f"looking_glass_collector:{collector_id}"
