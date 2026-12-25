### Added

- **BGP Looking Glass: BMP ingest (#4625).** Routers can report their BGP
  tables to the collector with BMP (RFC 7854, Loc-RIB RFC 9069), beside
  the existing peering sessions. Add a router under Network, Looking
  Glass: pick the tables to keep (pre-policy, post-policy, Loc-RIB) and a
  path limit. The collector accepts only the listed addresses and listens
  on TCP/1790 only while one is configured.
  Screenshot: none — the section needs a connected router to show anything.

### Migrations

- `c7e2b9a4d158` — #4625, BMP router table and BMP columns on looking
  glass peers and routes.
