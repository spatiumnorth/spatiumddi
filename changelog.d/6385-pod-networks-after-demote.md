### Fixed

- **Appliance: a node that leaves or joins a cluster no longer keeps the
  networks of its old pods (#6385).** Every demote and every promote left the
  network namespaces of the node's earlier pods behind, each with its address,
  until the next reboot. The pods that came next could be given the same
  addresses, and then two owners answered for one. The node now removes those
  networks when it leaves or joins a cluster.
