### Fixed

- DNS: serve-stale now serves stale answers on BIND9. The server did not keep expired records, so with the box ticked every cached name still went to SERVFAIL at the end of its TTL when the upstream was unreachable. A group that already has serve-stale on is fixed when its DNS servers are upgraded; keeping expired records takes some more of the resolver's cache (#6419).
