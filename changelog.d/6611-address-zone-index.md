### Fixed

- **An address with a zone index (`%...`) is checked before it reaches a
  config file.** Only a link-local server address (primaries, forwarders,
  also-notify, resolver servers) may carry one, and it must be an
  interface name, such as `fe80::1%eth0`. Everywhere else an address with
  a zone index is now refused with a message that says so. An entry stored
  earlier is left out of the config the DNS, DHCP and appliance hosts
  write, and logged; check the agent log if a list is shorter than what
  you entered. A DNS
  list that would admit more without the entry denies instead, also when it
  only names, with `!`, an access list that lost an entry.
