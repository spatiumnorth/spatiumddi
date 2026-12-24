### Fixed

- **Appliance: restarting the firewall no longer removes the Kubernetes network rules.** `systemctl restart nftables` (or `stop`) removed every nftables rule on the node, so containers lost the network until the cluster wrote its rules again. It now touches only the appliance's own firewall table ([#6210](https://github.com/spatiumnorth/spatiumddi/issues/6210)).
