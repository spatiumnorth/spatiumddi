### Fixed

- An address saved or imported as Static DHCP whose reservation is refused because of a conflicting one (the device already has a reservation, or the address is taken) is no longer left stored as Static DHCP with no reservation. Create, edit, bulk edit and address import keep what was typed, store the address as `allocated` (or the status it had before; an import row keeps its earlier values) and the warning says so (#6482).
