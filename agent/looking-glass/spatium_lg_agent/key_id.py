"""Which pre-shared key this agent is configured with (#4738).

A short fingerprint, sent on every heartbeat, so the control plane can show
an operator who is changing the key which agents already have the new one.
The key itself is only ever sent to ``/register``. Must match
``app.services.agent_psk.key_id``. A header, so an older control plane
ignores it.
"""

from __future__ import annotations

import hashlib

AGENT_KEY_ID_HEADER = "X-Spatium-Agent-Key-Id"


def key_id(key: str) -> str:
    raw = key.encode("utf-8", "surrogateescape")
    return hashlib.sha256(b"spatiumddi-agent-key-id\x00" + raw).hexdigest()[:16]
