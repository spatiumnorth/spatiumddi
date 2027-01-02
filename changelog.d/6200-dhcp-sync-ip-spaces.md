### Fixed

- DHCP: with the same network in more than one IP space, a Windows sync (and a DHCP import with no space picked) no longer writes a scope, reservations or leases onto whichever subnet it finds first. It uses the subnet the server group's scope is already on, or the one assigned to the group, and otherwise imports and updates nothing in IPAM for that network and says so ([#6200](https://github.com/spatiumnorth/spatiumddi/issues/6200)).
