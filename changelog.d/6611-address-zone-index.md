### Fixed

- **An address with a zone index (`%...`) is checked before it reaches a
  config file.** Only a link-local server address (primaries, forwarders,
  also-notify, resolver servers) may carry one, and it must be an
  interface name, such as `fe80::1%eth0`. Everywhere else an address with
  a zone index is now refused with a message that says so. In a DNS access
  list stored earlier the address stays and only the zone index is
  dropped, which matches the same clients: BIND9 never looked at it. Any
  other such entry stored earlier is left out of the config the DNS, DHCP
  and appliance hosts write, and logged. A DNS list that would admit more
  without one denies instead.
