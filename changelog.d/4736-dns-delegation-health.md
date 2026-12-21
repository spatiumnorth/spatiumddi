### Added

- DNS: scheduled delegation health checks. Each primary zone's parent NS set, glue and DS are compared with what the zone serves, and every parent nameserver is probed for a lame delegation; the result shows on the zone and in a Delegation health list, a `dns_delegation_unhealthy` alert (seeded disabled) and a `find_dns_delegation_health` Copilot tool. Zones with a parent in their own group are checked against the group with no outbound traffic; looking up a public zone's parent in the public DNS is a separate opt-in, off by default, listed in docs/PRIVACY.md.
