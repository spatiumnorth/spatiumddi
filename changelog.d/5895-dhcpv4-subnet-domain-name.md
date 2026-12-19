### Fixed

- A subnet's domain name is now sent to DHCPv4 clients as option 15 (domain-name) for an IPv4 scope that sets no `domain-name` of its own, as the docs already said; before, only DHCPv6 and the router advertisement used it. A scope's own `domain-name` still wins. (#5895)
