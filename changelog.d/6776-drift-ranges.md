### Fixed

- **Firewall drift lists subnet ranges to subnet readers.** The Palo
  Alto, Fortinet and Meraki drift reports still count every subnet with no
  firewall object; the ranges are listed only for subnets you may read,
  and the badge's hover text says when some are left out.
