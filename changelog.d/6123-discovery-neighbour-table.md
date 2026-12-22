### Fixed

- Discovery no longer misses devices on a /22 or larger that the appliance, or a Kubernetes or Compose host, is directly on. The sweep pinged the whole subnet at once, filled the node's neighbour (ARP) table, and the node dropped the rest of the pings without saying so, so working addresses were listed under **Allocated but not seen**. Sweeps now go in steps within one shared budget: a /24 takes as long as before, a mostly empty /20 about half a minute, and a large subnet where nearly every address answers several minutes. The appliance also raises the table's limits.
