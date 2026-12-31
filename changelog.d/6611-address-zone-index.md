### Fixed

- **An address with a zone index (`%...`) is checked before it reaches the
  DNS server's configuration (#6611).** Only a link-local server address
  (primaries, forwarders, also-notify) may carry one, and it must be an
  interface name, such as `fe80::1%eth0`. In DNS access lists, records,
  pool members and block list targets an address with a zone index is now
  refused. In an access list stored earlier the address stays and only the
  zone index is dropped, which matches the same clients: BIND9 never
  looked at it. Other entries that hold a `%` are left out and logged, and
  an access list that would admit more without one denies instead.
