### Added

- DNS: a dangling-records report lists A / AAAA records whose IP is in no subnet, unallocated, decommissioned or no longer seen by discovery, so they can be reviewed and then removed with the zone's existing bulk delete (`GET /api/v1/dns/dangling-records`, and the `find_dangling_dns_records` Copilot tool).
  Screenshot: dns-dangling-records
