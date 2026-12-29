### Fixed

- A failed Proxmox SDN request (403, 500, timeout), or a token that lost SDN.Audit, no longer removes the SDN networks or their gateway rows from IPAM. Only a cluster without SDN, or a network that is gone from a list the token may read, does (#7010).
