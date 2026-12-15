### Fixed

- Appliances on the hardened firewall base no longer report the legacy LAN-wide k3s rule (the detector matched the removed rule's text inside a `#` comment), so enabling firewall enforcement no longer needs the override and the conformity check stops failing hardened nodes (#5645).
