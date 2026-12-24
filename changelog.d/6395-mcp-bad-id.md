### Fixed

- **Copilot and MCP tools name an id that is not a UUID** (#6395).
  `get_subnet_summary`, and a number of other tools that list or propose by id,
  answered "Internal error." when given a CIDR or a name in place of an id. The
  call is now refused as invalid arguments, naming the argument and saying it
  must be a UUID. A blank optional id still means no filter.
- **The same for addresses and hosts** (#6395). A partial or malformed IP or MAC
  address on the DHCP lease, static and MAC block, multicast group and
  switchport tools, a resolver that is not an address on the DNS lookup tools,
  and a host that the ping, traceroute and whois tools refuse, also ended in
  "Internal error.". Each now says what is wrong. The spellings that worked
  before still do, and lease history still searches part of a MAC.
- **And a few other values** (#6395). An IPv6 address with a `%zone` (IP lookup,
  reverse DNS, and the do-not-probe check behind ping, port test and TLS
  certificate), an AS number too large to exist, a timezone name too long to
  look up and a host name that cannot be encoded no longer end in an internal
  error.
