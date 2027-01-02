### Fixed

- A lease a DHCP client declines, because something else already uses the address, now shows as `declined` instead of staying `active` until it expires (#6096). Lease history records who it was granted to, its DNS name is removed, and IPAM keeps the address taken until Kea's probation period ends. The DHCP agent has to be upgraded too.
