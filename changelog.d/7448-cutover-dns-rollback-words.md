### Fixed

- Windows cutover: Roll back of a DNS zone no longer says that its TTLs were never lowered when only the zone's own TTL had been. It names the zone's TTL and the number of records that got theirs back (#7448).
