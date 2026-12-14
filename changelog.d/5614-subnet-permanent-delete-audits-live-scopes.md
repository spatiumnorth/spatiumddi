### Fixed

- A forced permanent delete of a subnet now writes a `delete dhcp_scope` audit row for every live DHCP scope it takes with it, naming the scope, its subnet and how many pools, reservations and leases went too, and wakes the scopes' DHCP groups so their agents converge at once. Before, only the subnet's own row was written ([#5614](https://github.com/spatiumnorth/spatiumddi/issues/5614)).
