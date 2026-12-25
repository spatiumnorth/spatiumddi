### Fixed

- **A `KEA_LEASE_FILE` without `leases4` in its name no longer makes the DHCP container restart over and over** ([#6324](https://github.com/spatiumnorth/spatiumddi/issues/6324)): kea-dhcp4 and kea-dhcp6 were given the same lease file. The DHCPv6 file now has a name of its own beside it (`dhcp.csv` gives `dhcp-v6.csv`), and the DHCPv4 leases stay where they are. Names that have `leases4` in them, the default included, give the same two files as before.
