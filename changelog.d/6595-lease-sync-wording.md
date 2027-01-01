### Fixed

- **Settings no longer calls the DHCP lease sync additive** (#6595). The section said "Additive only", but the sync deletes what the server no longer lists: leases with their IPAM addresses and, for a Windows server, pools and reservations. It now says so, on the section and on the switch.
