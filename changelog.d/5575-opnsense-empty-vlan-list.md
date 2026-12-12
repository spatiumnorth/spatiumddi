### Fixed

- The OPNsense integration no longer fails the whole sync on OPNsense 26.7 when the firewall has no VLANs. 26.7 reports an empty VLAN set as an empty list rather than an empty object, which was mistaken for a degraded read (#5575).
