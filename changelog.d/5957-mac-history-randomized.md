### Fixed

- Phones' randomised MACs no longer trigger the default New-device rule when the address came from a DHCP lease pull, the Proxmox or UniFi mirror, or an IPAM edit: those paths now record the MAC's randomised flag and classification, and an existing row with the wrong flag is corrected the next time the MAC is seen (#5957).
