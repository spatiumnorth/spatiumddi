### Fixed

- DHCP: when two server groups reserve the same address on a subnet, removing one reservation no longer deletes or frees the address in IPAM, together with its DNS records. This covers deleting a scope or a single reservation, moving a reservation, an import's Overwrite, the Windows sync and the Trash. The address now goes to the remaining reservation, with its MAC and host name, and the Overwrite preview lists it as kept. Restoring the deleted scope does not take the address back (#6079).
