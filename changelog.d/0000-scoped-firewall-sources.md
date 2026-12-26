### Fixed

- Fleet firewall rules scoped to the management network or the VIP now match those addresses; a scoped rule whose source has no addresses on an appliance (or whose CIDR list is the other address family) renders nothing instead of a rule with no source match, and Preview and Effective say which rule and why. A CIDR source whose family contradicts the rule's family is refused at save.
