### Fixed

- The DHCP agent reloads Kea only when an IPv4 address on a served interface changes. A pod veth (no IPv4 address) appearing or disappearing with Kea's interfaces set to `*` no longer triggers a config reload, which restarted HA on hot-standby pairs and paused DHCP for a few seconds per pod start or stop (#5585). A second IPv4 address added to or removed from a served NIC is noticed and reloads Kea, so it gets (or loses) its socket (#5072).
