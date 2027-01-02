### Fixed

- Windows DHCP sync: a reservation removed on the server no longer deletes its IP address when a DNS alias, OT device, BACnet/IP device, multicast membership or DICOM AE hangs off it; the address stays as an allocated address with no reservation. A reservation that moves to another address takes those records with it. Sync leases and its audit row list the addresses kept ([#6025](https://github.com/spatiumnorth/spatiumddi/issues/6025)).
