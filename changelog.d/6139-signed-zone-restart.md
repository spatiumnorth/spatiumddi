### Fixed

- A signed BIND9 zone no longer comes out of a restart of the DNS server (a pod restart, a reboot, an upgrade) with an earlier serial, which left secondary servers elsewhere on their old copy, often until the next day (#6139). The DNS agent now keeps BIND's signed copy of each zone, so a large signed zone is also served signed from the start instead of without signatures for minutes (#6138). On the first start after an upgrade from 1.1.0, a zone whose signed copy 1.1.0 had already removed is signed again as before, and the agent says so in its log.
