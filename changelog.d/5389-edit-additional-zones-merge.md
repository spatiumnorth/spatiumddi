### Fixed

- Edit IP Space, Edit IP Block and Edit Subnet no longer put back another client's change to the Additional Zones list when your Save added or removed a different zone: the Save re-reads the row and applies only the zones you added or removed onto the list stored now. If another client switched the DNS settings to inherited in the meantime, the Save says so and sends nothing (#5389).
