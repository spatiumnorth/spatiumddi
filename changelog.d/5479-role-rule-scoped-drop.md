### Fixed

- Appliance firewall: a role-policy rule edited to a source scope, to `drop`, to icmp, or to no ports is now rendered into the node ruleset instead of being silently skipped (drops are emitted ahead of the role accepts). The base-chain 53/67 accepts and overlay-vs-builtin ordering are tracked separately in #5479.
