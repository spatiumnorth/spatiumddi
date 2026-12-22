### Fixed

- A DHCP import (ISC, Kea, Windows) now records each reservation's address in IPAM and publishes its DNS records, as creating the reservation by hand does; an address IPAM already records as something else is left as it is and named in the warnings. A live reservation also holds its address against Allocate IP, next-available, bulk allocate and the request portal when IPAM has no row for it, which covers installs that imported earlier; editing such a reservation creates its row. An Overwrite keeps the IPAM row, with its aliases, of a reservation the file makes again. (#6078)
