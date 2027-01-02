### Fixed

- **New Subnet and Edit Subnet show and set the subnet's domain name and DNS servers** (#7218) — both are on the DHCP tab, and a scope's dialog says when its domain name comes from the subnet. Since 1.1.1 that name is sent to DHCPv4 clients whose scope sets none, so check it on subnets where a script or an import set it. The subnet export and import now carry both settings. The DNS servers are used in IPv6 router advertisements only and are not sent to DHCP clients, as the IPAM guide now says; nothing an existing install hands out changes.
