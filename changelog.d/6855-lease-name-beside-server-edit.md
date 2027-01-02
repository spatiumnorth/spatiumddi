### Fixed

- **A device no longer stays without a name in DNS because a DNS server was
  changed in the same moment** (#6855). When a DNS server got another host,
  became the primary of its group, registered again or was deleted while a
  DHCP server reported a lease, the two changes could wait for each other.
  PostgreSQL then cancelled one of them. Often it was the part of the lease
  report that publishes the name, and nobody was told: the device had an
  address and no name until the lease was renewed. In the other cases the
  change of the server was answered "Internal Server Error". These changes now
  take the rows of the DNS servers in the order that every other DNS change
  does, and names whose publication a deadlock cancels are published by a
  second attempt. Moving a DNS server to another group could fail in the same
  way, or make another change of the group it leaves fail. The other change now
  fails far less often. The move can still be refused when such a change runs
  at the same moment, and can then be made again.
