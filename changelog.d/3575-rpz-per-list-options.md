### Added

- **Per-list RPZ options for BIND9 (#3575).** A blocking list can now set
  a policy override (`nxdomain`, `nodata` or `drop`, replacing the block
  mode for its block entries), an Extended DNS Error (`ede`, so clients
  learn why a name failed), whether hits are logged, a `max-policy-ttl`
  and `recursive-only`. They are fields on the list's edit form and the
  blocklist API. A policy zone merges every list a group or view draws
  on, so each zone option takes the first list (by name) that sets it; the
  losing list's API response and detail page name the winner
  (`rpz_option_conflicts`). A
  list that sets none renders as before. Setting one on a list applied
  to a group with a non-BIND9 server is refused.

### Migrations

- `b7e2d4a9c615` — #3575, five nullable `rpz_*` columns on `dns_blocklist`.
