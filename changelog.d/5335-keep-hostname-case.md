### Fixed

- IPAM and DHCP reservation hostnames keep the case you type (`Web-01` stays `Web-01`) instead of being lower-cased on save, and a Windows DHCP poll no longer lower-cases a reservation name it reads back. DNS names stay lowercase: the A / AAAA owner, FQDN, PTR target and CNAME alias target derived from a hostname are written in lowercase, a case-only rename sends no DNS update, and duplicate-name checks, DDNS matching and the drift check compare names case-insensitively. (#5335)
