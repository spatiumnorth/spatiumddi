### Added

- IPAM: a **Decommission host** action on an address previews everything tied to the host (its other addresses, DNS records pointing at it, DHCP reservations and MAC blocks), lets you untick rows, and removes the rest through the normal delete paths with one audit correlation id. Addresses and DNS records land in the Trash. The Copilot gets `find_host_footprint` (on) and `propose_decommission_host` (off by default). (#4493)
