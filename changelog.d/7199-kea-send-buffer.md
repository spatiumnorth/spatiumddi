### Fixed

- **DHCP replies are no longer thrown away when the node's network interface
  stands still for a moment (#7199).** Kea does not wait and does not try
  again when the send buffer of its socket is full. With the kernel's own
  size that was the case after about 160 replies, so in a burst a standstill
  of a quarter of a second could cost some of them. Those clients had their
  lease, but had to ask again. The appliance now sets that buffer to 1 MiB at
  boot, as it has done for the receive buffer since 1.0.2. It holds about 800
  replies. On Docker Compose and plain Kubernetes the host has to set it, and
  the DHCP guide says how.
