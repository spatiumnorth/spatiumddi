### Fixed

- A DHCP reservation deleted by hand just as an import overwrote its scope could take the earlier host's name, MAC and status with it for good. The import now locks the addresses before it decides what to do with them (#6787).
