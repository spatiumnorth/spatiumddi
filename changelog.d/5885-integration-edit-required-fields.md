### Fixed

- Editing a vSphere target no longer accepts an empty or blank user name; the edit now refuses it with the same message as the create. The edits of the PAN-OS, FortiGate, OPNsense, Meraki, Tailscale, Docker, Kubernetes, UniFi, Proxmox and cloud integrations get the same treatment for their required host, port, endpoint, URL, ID, CIDR, mode and name fields (#5885).
- Sending `null` for a required field on those same edits now answers 422 naming the field instead of a 500; fields that can be cleared still clear (#5885).
