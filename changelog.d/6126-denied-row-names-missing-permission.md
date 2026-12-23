### Fixed

- **A denied audit row names the permission that is missing (#6126).** For
  a request that needs more than one, the row named the first on the list
  even when the user had it, for example `dns_group` when the zone read was
  what failed. It now names the first one the user does not hold.
