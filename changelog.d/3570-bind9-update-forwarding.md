### Added

- BIND9 server groups gain `allow-update-forwarding` (an address-match list; empty and not rendered by default), `stale-refresh-time`, `max-recursion-queries` and `max-query-count`, and a secondary zone can carry its own `allow_update_forwarding`. They are editable on the group Options tab, through the API and the copilot's group-options tools; the API refuses an undefined ACL or key, a malformed list, a zone list on a non-secondary zone, and any of them on a PowerDNS or Technitium group. A group that sets none keeps its bundle and `named.conf` unchanged (#3570).
  Screenshot: dns-group-options-serve-stale

### Migrations

- `b8e3d6a14f72` adds `allow_update_forwarding`, `stale_refresh_time`, `max_recursion_queries` and `max_query_count` to `dns_server_options`, and `allow_update_forwarding` to `dns_zone` (#3570).
