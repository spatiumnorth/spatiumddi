### Fixed

- **Every private address of an AWS machine is in IPAM (#7008).** The Cloud
  mirror read only the primary address of each network card. The secondary
  ones, which are the addresses of the pods on EKS, read as free, and the
  subnet's used count was too low by as many. Each has its row now, without
  a host name, so that no DNS name comes from it, and with the machine in
  its description. Where the Kubernetes mirror has the pods too, the row
  gets the pod's name. The Ansible inventory leaves such an address out
  until somebody names or describes it. Expect more rows, and fuller
  subnets, after the first sync. An Elastic IP on such an address says
  which machine it is attached to. A sync of thousands of addresses is
  faster than before, and one of more than 32,767 no longer fails.
