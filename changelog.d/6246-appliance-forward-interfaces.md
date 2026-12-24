### Changed

- **The appliance no longer forwards packets between the networks it is
  attached to.** It forwards what the cluster needs: what its pods send,
  replies, published ports and addresses (NodePort, hostPort, MetalLB) and
  cluster nodes reaching pods. The Web UI, DNS, DHCP and relays are answered on
  every interface as before. If you route through an appliance on purpose, turn
  this off on that node; see "What the appliance forwards" in the appliance
  guide. A node gets this when it boots the upgraded slot.
- The appliance firewall accepts the apiserver and kubelet ports from IPv4 pod
  and Service addresses on the pod bridge only, and refuses those addresses on
  these ports from outside the node unless they are another node's.
