### Fixed

- An Nmap scan of a large subnet that the appliance, or a Kubernetes or Compose host, is directly on no longer reports working addresses as down. The scan filled the node's neighbour (ARP) table and the node dropped the rest of its probes without saying so. A subnet is now scanned in parts, within the budget discovery sweeps use, so a large subnet where most addresses answer takes several minutes; one such scan runs at a time and the others wait queued, and a scan that runs out of time says which addresses it did not cover.
- Cancelling a running Nmap scan now stops it, also when the scan is then deleted, or finishes at the same moment.
