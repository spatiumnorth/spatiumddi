### Fixed

- Edit Address now opens for an address-set delegate whose read covers only the set's subnet: reading one address by id (`GET /ipam/addresses/{id}`) is admitted for a read scoped to that address's subnet, as the subnet's address list already was, and still refused for an address in any other subnet (#5206).
