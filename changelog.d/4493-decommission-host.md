### Added

- IPAM: a **Decommission host** action on an address previews everything tied to the host (its other addresses, DNS records pointing at it, DHCP reservations and MAC blocks), lets you untick rows, and removes the rest through the normal delete paths with one audit correlation id. Removed addresses become orphans (restoring one publishes its own DNS records again), other DNS records go to the Trash, and reservations and MAC blocks are removed outright. The Copilot gets `find_host_footprint` (on) and `propose_decommission_host` (off by default). (#4493)
  Screenshot: none — a dialog opened from an address row's menu, no route of its own
