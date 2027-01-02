### Fixed

- **One name that cannot be written to DNS no longer costs up to 99 other
  devices theirs** (#6938). The names of the leases that a DHCP server
  reports are published in groups of up to 100. When the write of one name
  failed, no name of its group was published, and the devices had an address
  but no name until their leases were renewed. The log had one line about the
  group, with neither the address nor the real error. Now only the name that
  failed is left out, and the log line has the address, the name and the
  error. When a DNS server of the group is deleted at that moment, or
  PostgreSQL ends the publish because of a deadlock, the group is published
  again and no name is lost.
