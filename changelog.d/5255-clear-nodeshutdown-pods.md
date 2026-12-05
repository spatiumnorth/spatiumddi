### Fixed

- Appliance: pods the kubelet refused with reason `NodeShutdown` while a node was shutting down are now removed at boot like the other pods a shutdown leaves, so the Cluster screen no longer reads healthy workloads as degraded after a reboot (#5255).
