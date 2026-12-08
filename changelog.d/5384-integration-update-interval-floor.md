### Fixed

- Editing an integration target through the API (Docker, Kubernetes, Proxmox, Tailscale, UniFi, OPNsense, PAN-OS, FortiGate, Meraki, Cloud) is now held to the same minimum sync interval as creating one (30 s, Cloud 60 s); a lower value is refused with a 422 instead of being stored and swept on every beat tick (#5384).
