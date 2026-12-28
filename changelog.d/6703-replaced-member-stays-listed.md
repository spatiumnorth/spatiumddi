### Fixed

- **A replaced member no longer stays in the list of nodes (#6703).** A
  box that is replaced while it still runs can join the cluster once more
  by itself, when k3s starts on it right after the Replace. The first
  node of the control plane then took it out of etcd again, but left its
  Kubernetes node there. Fleet said `left`, while the Cluster page showed
  a second node that was not ready and called a cluster of one node HA,
  cluster DNS waited for a place for its second copy, and a Redis copy
  could go on waiting for the box. The node now goes as well, and what
  was tied to it is freed. A box that you promote again keeps its node. A
  node that is in the list from before the upgrade stays: the appliance
  page of the guide says how to remove it.
