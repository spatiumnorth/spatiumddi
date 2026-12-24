### Changed

- **The appliance forwards packets for the cluster's internal networks only
  between its own nodes and pods.** A machine elsewhere that routes the pod
  or Service CIDRs by way of an appliance no longer reaches them. Published
  addresses and ports (the Web UI, DNS, DHCP, NodePorts, hostPorts and
  MetalLB addresses) work as before. If you added such a route on purpose,
  use one of those instead; see "Pod and Service networks" in the appliance
  guide. A node gets this when it boots the upgraded slot, so on a cluster it
  is complete once every node is upgraded.
