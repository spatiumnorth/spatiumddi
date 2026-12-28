### Fixed

- IPAM: searching IP addresses no longer reads the whole address table for a host name, FQDN or MAC, so those searches answer much faster on a large install. The upgrade builds three new indexes, which takes longer the more addresses there are; addresses can still be edited meanwhile.
