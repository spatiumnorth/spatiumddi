### Fixed

- New device alerts and the New devices page no longer say a MAC came from a sweep when it was written by an IPAM edit, a DHCP reservation, the lease pull or the UniFi or Proxmox mirror. Each now records its own source, and the presence lookup no longer counts a MAC that was only ever written, never seen, as a ping sighting. A write does not replace the source of a real sighting. Rows written before the upgrade keep `sweep` until another path sees the MAC (#5966).
