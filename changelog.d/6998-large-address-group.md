### Fixed

- **A large address group no longer stops the mirror of a firewall (#6998).**
  A group with some hundred members on a FortiGate, a Palo Alto firewall or in
  a Meraki organization ended every sync of it with a database error, and its
  objects, NAT rules, subnets and leases stayed as they were. The group is
  mirrored now, with all its members. An object or a NAT rule that the
  database cannot store is left out alone, and the row of the firewall says
  which one and why. A sync also stopped writing every object with an address
  again when nothing had changed.

### Migrations

- `e7c3a95d1b60` (#6998) drops the index on the value of a firewall object.
  No query used it.
