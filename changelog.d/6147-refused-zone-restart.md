### Fixed

- A BIND9 zone that BIND refuses to load (for example one with an apex NS record that names a host with no address) no longer goes back to an older copy when the DNS server restarts (a pod restart, a reboot, an upgrade). The newest record changes, which BIND had not yet written to the zone file, stay served, on the secondary servers too. Such a zone also no longer answers SERVFAIL after the DNS server crashed or was stopped part way through starting (#6147).
