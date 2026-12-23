### Fixed

- **The DHCP packet-loss alert no longer counts requests Kea never listened for** — on a Kea without its own queue-full counter (3.0.x), requests arriving on an interface Kea had no socket on were reported as evicted from its packet queue, and the alert blamed a CPU shortage. They are no longer counted, and the DHCP agent logs `kea_not_listening` with the interface names (#6282)
- **The DHCP packet-loss alert fires again when Kea's packet queue overflows** — with Kea 3.2.1 the requests thrown away from a full queue were not counted as evictions, so no alert was raised. The DHCP agent now reads Kea's own count and no longer includes those requests in the receive-drop figure. DHCPv4 only; upgrade the DHCP agent to get it (#6297)
