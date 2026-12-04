### Fixed

- The IPAM warning for a private address published into a public-facing DNS server group (#25) now names only the zone and server group the caller can read; otherwise it says the address's DNS zone is served by a public-facing server group, with the `zone` and `group` fields empty.
