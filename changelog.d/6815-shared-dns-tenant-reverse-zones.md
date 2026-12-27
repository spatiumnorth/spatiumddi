### Fixed

- **Behaviour change.** A subnet that a tenant user creates or resizes no longer creates reverse DNS zones in the shared DNS server group. A reverse zone that already exists is still used. Where part of the network has none, the answer says so, those addresses get no PTR record, and an operator creates the zone, for example with the subnet's reverse-zone backfill. Reverse zones made earlier are kept. Subnets created by operators work as before.
