### Fixed

- The DHCP agent's DISCOVER flood watch now counts DISCOVERs forwarded by a relay that sends from a UDP source port other than 67 or 68 (RFC 8357), which it used to miss entirely (#5707).
