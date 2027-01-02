### Fixed

- **The Windows DHCP import and the cutover parity check now read the
  options set for the whole server (#6987).** DNS servers or a domain name
  set under Server Options were not seen: the import made scopes without
  them and parity said "in parity", so clients lost them at the switch. Each
  scope now takes the server options it does not set itself, and a missing
  one is a parity difference. Run the parity check again on DHCP items of an
  existing cutover plan; the switch refuses a report from before. Scopes
  imported earlier are not changed: add the options to them.
