### Fixed

- **Looking up an IP address by MAC read the whole address table** ([#6411](https://github.com/spatiumnorth/spatiumddi/issues/6411)): switch and router polls, discovery sweeps and, with the new-device watch on, DHCP lease events slowed down as IPAM grew. `ip_address.mac_address` is now indexed. The upgrade builds the index without blocking writes.
