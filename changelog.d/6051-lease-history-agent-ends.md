### Fixed

- A Kea lease that the DHCP server reports as released, expired or declined now appears in lease history, once per server, so you can still see who held an address after the lease itself is gone (#6051). Released and declined leases are now also removed from the live lease list 24 hours after their expiry, as expired ones already were. History lost before this change cannot be recovered.
