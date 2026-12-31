### Fixed

- **An address with a zone index (`%...`) is checked before it reaches the
  DNS server's configuration (#6611).** Only a link-local server address
  (primaries, forwarders, also-notify) may carry one, and it must be an
  interface name, such as `fe80::1%eth0`. In DNS access lists, records,
  pool members and block list targets an address with a zone index is now
  refused. An entry stored earlier is left out of the DNS configuration
  and logged; check the server's log if a list is shorter than what you
  entered. A list that would admit more without the entry denies instead,
  also when it only names, with `!`, an access list that lost an entry.
