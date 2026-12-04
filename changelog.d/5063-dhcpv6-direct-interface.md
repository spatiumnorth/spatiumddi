### Fixed

- A DHCPv6 client on the same link as the DHCP server (no relay) was answered NoAddrsAvail even with free addresses in the scope's pool, because no DHCPv6 subnet was ever bound to a network interface and Kea picks a direct client's subnet by the interface it arrived on. The agent now binds a DHCPv6 scope to the host interface whose global (or ULA) address lies inside the scope's prefix, when exactly one interface does and Kea listens on it. Relayed selection is unchanged, and groups in relay socket mode are left alone. (#5063)
