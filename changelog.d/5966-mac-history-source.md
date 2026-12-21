### Fixed

- New device alerts and the New devices page no longer say a MAC came from a sweep when it was written by an IPAM edit, a DHCP reservation, the lease pull or the UniFi or Proxmox mirror. Each now records its own source, and the presence lookup no longer counts an IPAM edit or a mirror write as a ping sighting. Rows written before the upgrade keep `sweep` until the next write or sighting (#5966).
