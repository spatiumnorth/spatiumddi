### Added

- SpatiumDDI now warns when one subnet is answered by two independent DHCP systems: a Kea group and a Windows DHCP group, or either and a firewall (OPNsense, FortiGate, PAN-OS) mirroring DHCP leases onto it. A failover pair (Kea HA, Windows failover) counts as one system. The finding shows as a banner on the subnet, in `GET /dhcp/dual-served-subnets`, in the `find_dhcp_dual_served_subnets` Copilot tool, and as the built-in conformity policy "Subnets are answered by one DHCP system" (off until enabled). (#4724)
