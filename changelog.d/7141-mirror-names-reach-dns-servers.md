### Fixed

- **Names from a Kubernetes, NetBird or Tailscale sync now reach the DNS servers** (#7141). A name that a sync added, moved or removed changed in SpatiumDDI only, so the servers answered as before until something else made them rewrite their zones, and on a server without an agent for good. Each change is now queued like a record made by hand, and deleting a cluster, instance or tenant removes its names too. A name that was already missing or stale before the upgrade is not re-sent by a sync with nothing new in it.
