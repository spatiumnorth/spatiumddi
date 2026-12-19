### Fixed

- The DHCP agent's DISCOVER flood watch, and the passive fingerprint sniffer, now read DHCP forwarded by a relay that sends from a UDP source port other than 67 or 68 (RFC 8357), which both used to miss entirely (#5707).
