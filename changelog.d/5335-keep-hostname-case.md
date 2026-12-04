### Fixed

- IPAM and DHCP reservation hostnames keep the case you type (`Web-01` stays `Web-01`) instead of being lower-cased on save. DNS records, FQDNs and PTR targets derived from them stay lower-case, and duplicate-name checks, DDNS matching and the drift check compare names case-insensitively. (#5335)
