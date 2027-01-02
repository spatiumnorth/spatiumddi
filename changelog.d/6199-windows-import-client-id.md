### Fixed

- **Kea no longer refuses its whole configuration when a reservation has both a MAC address and a client ID** (#6199). Every reservation imported from Windows DHCP carried both, so the agent stayed on the old configuration and no later DHCP change was applied. Kea now gets one identifier per reservation (the MAC), existing rows are fixed without editing them, and the import no longer stores a Windows client ID that only repeats the MAC.
