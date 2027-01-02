### Changed

- On BIND9 and Technitium, zone transfers are granted to the key the control plane signs with and to the keys that `allow-transfer` names, as on PowerDNS. **Before upgrading:** a secondary (or any other client, such as external-dns) that pulls zones with a key of the group that `allow-transfer` does not name is refused after the upgrade. Name the key there first (`key <name>;`), in the group's options or in the zone's own list. This includes a SpatiumDDI secondary zone that pulls from another group's primary with a key both groups hold.
