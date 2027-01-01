### Fixed

- **Appliance: a demote where k3s failed to start once no longer leaves the node failed for good** ([#6399](https://github.com/spatiumnorth/spatiumddi/issues/6399)). The leave now waits for k3s even when its first start fails. A node that had already reset itself when the leave failed is removed from the cluster, which is then sized without it; its row reads `failed` until the node is Ready on its own, then `left`. A node an earlier release left this way is picked up on its next heartbeat. Replace on a node that was being demoted no longer keeps the cluster sized for it.
