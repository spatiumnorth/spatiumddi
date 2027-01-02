### Fixed

- **Lease reports are no longer refused while a backlog of expired DHCP
  leases is cleaned up (#6447).** The cleanup runs every 5 minutes, and it
  held every lease that had run out until it was done with the last one.
  After a DHCP server had been off for longer than its leases last, that
  took minutes, and each report naming one of those leases was refused
  with a 503. It now frees 25 leases at a time and lets the reports in
  between. A run stops after 3 minutes and leaves the rest to the next
  one; its audit row says how many (`leases_left`).
