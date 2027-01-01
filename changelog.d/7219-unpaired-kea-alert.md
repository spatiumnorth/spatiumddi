### Fixed

- **The "DHCP scope served uncoordinated" alert also covers a hot-standby or load-balancing group that does not work as a pair** (#7219) — a missing HA Peer URL, two servers both in `partner-down`, or a pair that refused its configuration could hand one address to two clients with no alert. It now fires after 5 minutes. A server that has lost contact with its partner shows `communications-interrupted` (amber) instead of a green `hot-standby`.
