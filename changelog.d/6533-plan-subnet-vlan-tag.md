### Fixed

- A subnet put on a VLAN by applying an IPAM plan, or created by the NetBox
  import, had an empty VLAN ID, so exports and VLAN-number filters missed it.
  It now carries the VLAN's tag. Subnets already made this way get it when
  saved with their VLAN again (#6533).
