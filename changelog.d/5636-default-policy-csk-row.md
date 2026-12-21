### Fixed

- The built-in `default` DNSSEC policy no longer claims a KSK plus a 90-day auto-rolled ZSK: its stored row and the `GET /dns/dnssec-policies` description now say it is BIND's single combined signing key (CSK) with an unlimited lifetime (#5636).
