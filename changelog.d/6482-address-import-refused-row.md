### Fixed

- An address import row refused because of a conflicting DHCP reservation (the device already has one, or the address is taken) is no longer left stored as Static DHCP with no reservation. It goes back to its earlier status, a new or already unreserved address becomes `allocated`, and the warning says so (#6482).
