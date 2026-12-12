### Fixed

- A permanent subnet delete no longer deadlocks with a Sync DNS Apply on the same subnet (HTTP 500 on the Apply): the delete now locks the subnet's address and zone rows before it takes the audit-chain lock, the order every other writer uses (#5370).
