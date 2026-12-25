### Fixed

- **"Sync Leases" on a Windows DHCP server no longer fails when another DHCP change is saved at the same moment** ([#6480](https://github.com/spatiumnorth/spatiumddi/issues/6480)). Saving a MAC block (or a scope or option change) while a sync was running could deadlock with it, and one of the two answered 500. Editing a DHCP server, syncing a Kea server's config and an agent heartbeat that reported lease repairs could deadlock the same way.
