### Fixed

- **A Kea HA pair no longer deadlocks on the address rows** (#6290). When both members reported the same new leases at once, a lease batch could answer 500, or the names of a batch could be dropped until the next renewal. The Windows lease pull, the L2 sniffer and the discovery sweep no longer wait for those rows out of order either.
