### Fixed

- A failed Proxmox SDN request (403, 500, timeout) no longer removes the SDN networks or their gateway rows from IPAM. Only a cluster without SDN (404), or an answer without the network, does (#7010).
