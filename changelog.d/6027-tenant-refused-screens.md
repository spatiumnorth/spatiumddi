### Fixed

- **A tenant user is no longer offered the rest of what its tenancy refuses in IPAM.** The DNS and DHCP
  settings, the DDNS domain override, the customer, site, provider, VRF, ASN, VLAN and custom field
  pickers, tag suggestions, the zone list in Populate from DNS and an address's network, certificate,
  blocklist and fingerprint panels now say they are not available, not "None". The DHCP Pools, Aliases,
  Address Sets, NAT and BGP subnet tabs are no longer shown. A tenant user also cannot turn a subnet's
  scheduled discovery or its profiling of new DHCP leases on, or make one that is on run more often
  or change its scan preset; the API now refuses these as it refuses Discover now and Profile.
  ([#6027](https://github.com/spatiumnorth/spatiumddi/issues/6027))
