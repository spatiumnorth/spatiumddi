### Fixed

- The IPAM confirm warning for a private address published into a public-facing DNS server group (#25), on address create, edit and Allocate next IP, now names the zone only to a user who can read that zone and the server group only to a user who can read that group; otherwise it says the address's DNS zone is served by a public-facing server group, and the `zone` / `group` fields are left out of the warning.
