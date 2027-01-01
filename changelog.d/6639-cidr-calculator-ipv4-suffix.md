### Fixed

- **The CIDR calculator reads IPv6 addresses that end in an IPv4 one** (#6639). `::ffff:192.0.2.1`, `64:ff9b::192.0.2.33` and the like now give their breakdown instead of "Invalid IPv6 address".
