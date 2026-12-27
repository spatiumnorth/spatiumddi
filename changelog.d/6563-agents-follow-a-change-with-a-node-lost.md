### Fixed

- **A change reaches the DNS and DHCP agents while a node is lost (#6563).**
  Their pods are replaced one node at a time, and Kubernetes counted the pod
  of a lost node as that one. So a new agent key, a new setting and a restart
  from the console reached no agent until the node was back, and nothing said
  so. Once a node has been away for five minutes and a change waits, the
  supervisor takes the lost node's pod out of the list, and Kubernetes goes on
  with the other nodes, one at a time. A node that was only cut off may still
  run its old agent when it is back: the new one waits until that has ended,
  so that two never serve side by side. A healthy cluster and a node that only
  reboots see no change.
