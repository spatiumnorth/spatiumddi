### Fixed

- **Docs diagrams and architecture pages match the code again ([#5143](https://github.com/spatiumnorth/spatiumddi/issues/5143)).**
  The monthly semantic review found diagrams and prose that described
  behaviour the code does not have. Corrected: the agents no longer
  pair (PSK → JWT only); Windows DNS records go over WinRM whenever
  credentials are set; the supervisor calls the control plane, not the
  reverse; the Kea agent renders and `config-reload`s its own config;
  the IPAM tree shows a utilization dot, not a bar or VLAN; the
  appliance stores k3s state in embedded etcd, ships arm64 ISOs, and
  runs MetalLB for the DNS and DHCP-relay VIPs with opt-in BGP; the
  Patroni HA topology and beat leader election are no longer presented
  as supported; and the perf client rebinds 4 s after an unanswered
  renew, not at T2.
