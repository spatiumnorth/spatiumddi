### Fixed

- Editing the MAC, host name or status of an address whose DHCP reservation sits in the Trash with its deleted scope now carries the edit to that reservation, so restoring the scope no longer writes the old MAC and host name back over the address (#5651).
- Deleting that address (soft or permanent, single, bulk or an orphan purge) now removes the reservation in the Trash with it, so the scope's Restore no longer re-creates an address the operator deleted. An edit that would give the reservation a MAC a live reservation of the group already holds is answered with a warning instead of being left for the Restore to refuse (#5651).
