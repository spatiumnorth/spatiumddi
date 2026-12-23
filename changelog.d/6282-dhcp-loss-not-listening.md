### Fixed

- **The DHCP packet-loss alert no longer counts requests Kea never listened for** — when Kea had no socket on an interface (for example one that was down when Kea started and came up later), the requests arriving there were reported as evicted from Kea's packet queue, and the alert blamed a CPU shortage. They are no longer counted, and the DHCP agent logs `kea_not_listening` with the interface names (#6282)
