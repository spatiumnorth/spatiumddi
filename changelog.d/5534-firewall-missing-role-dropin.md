### Fixed

- Appliance firewall: a `spatium-role.nft` deleted by hand from `/etc/nftables.d` was never put back, because neither the desired hash nor the applied hash changes. The supervisor pod now mounts `/etc/nftables.d` read-only and re-applies the firewall once when the role drop-in is missing, without retrying in a loop if the apply keeps failing. (#5534)
