"""BMP (BGP Monitoring Protocol, RFC 7854) monitoring station (#4625).

A second way to feed the Looking Glass, beside the GoBGP peering sessions:
a router opens a TCP session to the collector and reports what it received
from its own neighbours. GoBGP is a BMP client only, so the station is ours.

* :mod:`.wire` — the parser (pure functions over bytes, never raises anything
  but :class:`~.wire.BMPError`).
* :mod:`.rib` — per-router state: neighbours, their tables, what changed since
  the control plane last heard.
* :mod:`.station` — the listener and the control-plane sync.

A station never writes to the router (RFC 7854 section 3.2), so this mode
cannot advertise a route by construction.
"""
