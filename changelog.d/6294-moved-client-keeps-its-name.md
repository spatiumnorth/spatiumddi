### Fixed

- **A device that gets a new DHCP address keeps its DNS name (#6294).**
  The new address could be published as `dhcp-<address>`, and the
  device's own name left without a record until it next renewed, when
  the DHCP agent's report was cut between the new lease and the end of
  the old one, or when another device took the old address in the same
  report.
