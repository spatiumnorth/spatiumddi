### Fixed

- A DHCP reservation for a subnet's network or broadcast address is now refused, and one for its gateway asks first (`"force": true` in the API). Deleting it leaves the gateway reserved, and Next available no longer offers the gateway's address (#6489).
