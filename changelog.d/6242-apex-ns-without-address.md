### Fixed

- A name server (NS) record at the top of a BIND9 zone whose name has no A or AAAA record in the zone is now warned about when it is saved (and when its last address is removed). The zone page says what is served and lists the changes a server has refused, and adding the address publishes the NS record without another edit (#6242).
