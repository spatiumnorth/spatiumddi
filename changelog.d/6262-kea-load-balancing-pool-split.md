### Fixed

- **A Kea pair in load-balancing mode no longer offers one address to two new clients.** Both servers offered from the whole pool, so two devices that asked at the same moment could end up with the same address. Each dynamic pool is now split between the two servers, and existing leases keep their address at renewal and reboot. One server's half can now run out while the other half is free, and a device that has forgotten its lease can be given a new address; pools you already split by hand are left as they are ([#6262](https://github.com/spatiumnorth/spatiumddi/issues/6262)).
