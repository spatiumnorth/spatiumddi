### Fixed

- The control-plane, DNS and DHCP relay VIPs now refuse addresses that cannot work, among them the gateway's address and a node's own, which MetalLB would have announced as its own (#7377).
