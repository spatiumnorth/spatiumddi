### Fixed

- **A subnet that an integration mirrors can still be restored from the Trash
  after the next sync (#6963).** The sync did not see the subnet in the Trash
  and made a bare one for the same network, and the Restore of the real one,
  with its DHCP scope, reserved addresses and notes, was refused because of it.
  A sync leaves such a network out now, and the integration's page says so:
  restore the subnet and the next sync goes on in it, or delete it in the Trash
  for good and the next sync makes a new one. Where an earlier sync has made a
  bare subnet already, delete that one and restore the real one. This is so for
  every integration that makes subnets: Docker, Kubernetes, Proxmox, UniFi,
  OPNsense, Fortinet, PAN-OS, Meraki, Tailscale, NetBird and the clouds.
