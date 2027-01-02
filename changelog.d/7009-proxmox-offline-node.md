### Fixed

- While a Proxmox cluster node is offline, the mirror keeps the node's own addresses and the networks of its own bridges instead of deleting them and offering them as free. The other nodes are still synced in full, also with "Include stopped" on (#7009).
