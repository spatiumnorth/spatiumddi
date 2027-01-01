### Fixed

- Removing the AAAA record of the name server `ns1` while its A record stayed (or the other way round) made a BIND9 server also answer `127.0.0.1` for it until its next full configuration apply. Giving `ns1` an AAAA record now also takes that placeholder address out. Needs the new DNS agent image.
