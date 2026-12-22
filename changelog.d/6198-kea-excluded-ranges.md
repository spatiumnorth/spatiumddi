### Fixed

- **Kea no longer leases addresses that a Windows scope excluded** (#6198). An imported or synced Windows scope keeps each exclusion as a range inside the dynamic pool, and Kea got the whole pool. Excluded and reserved ranges are now cut out of the pools Kea serves, and pool occupancy and next-free-address allocation count the same way. Pools with nothing inside them are rendered as before.
