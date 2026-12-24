### Fixed

- **A DICOM or OT device CSV import no longer links a new entry to an IP address whose subnet is in the Trash** (#6060). The row now gets the same error as an address IPAM does not hold, and matches again once the subnet is restored. An address that is also in a live subnet now resolves to that one instead of being reported as ambiguous. Creating an E911 `ip` binding to such an address is refused too.
