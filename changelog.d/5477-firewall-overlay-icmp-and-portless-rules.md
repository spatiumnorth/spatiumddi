### Fixed

- Appliance firewall: fleet and appliance rules with protocol `icmp` / `icmpv6`, or `tcp` / `udp` with no ports, rendered text `nft` refuses, so every node the rule reached failed its firewall reload. They now render as `meta l4proto …` matches, the API refuses ports on icmp rules (and an address family the protocol can never match) with a 422, and the rule editor disables the ports box and the mismatched family for icmp.
