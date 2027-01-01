"""What a DNS or DHCP agent server waiting for approval may do.

A held server (``DNSServer.pending_approval``, ``DHCPServer.agent_approved``
false) may register, poll its config (answered ``pending_approval``) and
heartbeat. Every other agent route refuses it, so nothing it reports is
stored and nothing is handed to it until an operator approves it.

The refusal is 425 Too Early, chosen for what released agents do with it.
401 and 404 make an agent discard its token and register again. Any other 4xx
is read by its spool (#1077) as a verdict on the batch, which it then drops.
425 is one of the statuses every release's spool keeps and replays
(``spool.classify_status``), and unlike a plain 500 it never counts towards
setting an entry aside as poison.

It is not an :class:`~app.api.agent_auth.AgentAuthRefused`: the token is good,
and a held agent asks again for as long as it is held, so a refusal writes no
audit row.
"""

from __future__ import annotations

from fastapi import HTTPException, status

#: Seconds, for a client that reads ``Retry-After``. The released agents pace
#: their retries themselves.
_RETRY_AFTER_SECONDS = 30


def held_for_approval() -> HTTPException:
    return HTTPException(
        status.HTTP_425_TOO_EARLY,
        "This agent server is waiting for approval. Retry after it is approved.",
        headers={"Retry-After": str(_RETRY_AFTER_SECONDS)},
    )
