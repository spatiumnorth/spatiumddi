### Fixed

- **A rolling upgrade's drain takes the node out of the MetalLB VIPs
  before it evicts the node's web pod (#5764).** In BGP mode the router
  heard of a drained node's withdrawal 4 to 9 s after kube-proxy on that
  node had stopped taking new connections to the web VIP, so the new
  connections the router still sent there waited out TCP retries or
  failed. The drain now labels the node
  `node.kubernetes.io/exclude-from-external-load-balancers=spatium-drain`,
  waits 15 s for the routes to go, evicts as before, and removes the
  label once the eviction loop ends. An expiry annotation and a new beat
  task (every 60 s) remove a label that a worker lost mid-drain left
  behind. A one-node install drains as before, and an operator's own
  exclusion label is left alone. While the label is on, every MetalLB
  VIP leaves the node, the DNS and DHCP relay VIPs included. A plain
  roll of the frontend (a chart change, the frontend roll at the end of
  an upgrade, a rollout restart) is not covered.
