### Fixed

- DHCP: an interface that had no link when Kea started (a slow switch after a power cut, a cable out, a VLAN brought up later) is served once the link is there. The agent has Kea open the missing socket without a reload, so an HA pair keeps its state (#6274).
