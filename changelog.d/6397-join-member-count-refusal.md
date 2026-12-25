### Fixed

- **Appliance: a first cluster join that etcd refused with "member count is unequal" now starts k3s once more before it rolls back ([#6397](https://github.com/spatiumnorth/spatiumddi/issues/6397)).** The row read failed with "k3s did not come Ready within 180s" after 20 to 41 seconds, and an operator could take the node for slow or broken. If the second start is refused too, the reason now names the refusal and the join is retried by itself as before; a k3s that stopped for any other unrecognised cause reads "k3s stopped before the node was Ready".
