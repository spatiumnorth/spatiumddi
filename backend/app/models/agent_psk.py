"""An open overlap for an agent pre-shared key change (#4738).

One row per agent kind, present only while an operator's overlap is open. It
holds the sha256 of the key the control plane was configured with when the
overlap was opened, so agents that still have that key can register after the
environment variable has changed. The key itself is never stored.
"""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import DateTime, String, func
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base


class AgentPskOverlap(Base):
    __tablename__ = "agent_psk_overlap"

    #: ``dns`` | ``dhcp`` | ``lg``
    kind: Mapped[str] = mapped_column(String(8), primary_key=True)
    previous_key_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    #: Short fingerprint of the same key, comparable with the servers'
    #: ``agent_key_id``.
    previous_key_id: Mapped[str] = mapped_column(String(16), nullable=False)
    #: Fingerprint of a different key some api process has been started with
    #: since. While the api restarts one replica at a time, a replica that
    #: still has the previous key must not judge the change by its own.
    new_key_id: Mapped[str | None] = mapped_column(String(16), nullable=True)
    opened_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    opened_by: Mapped[str] = mapped_column(String(255), nullable=False)
