### Fixed

- **A DHCP failover pair keeps serving while one server is off (#7209, #7221).** With names in the HA Peer URLs (Docker Compose, Kubernetes), the next saved change or a restart could stop the remaining server from answering at all, because it could no longer look up its partner's name. Separately, in hot-standby a new subnet was never served while the other server was off. Both now work, and the pair reconnects within about 30 seconds once the partner's name is back. Upgrade the DHCP agents as well as the control plane.
