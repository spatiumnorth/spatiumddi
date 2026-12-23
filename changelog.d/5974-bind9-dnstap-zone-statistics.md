### Added

- **BIND9 dnstap per server group, and per-zone query statistics (#5974).** A group's Options tab can switch on dnstap: the DNS agent reads the query and response feed, filters it by zone, samples it and writes it to a rotated file on the server or sends it to a collector you name over TCP or syslog. A zone can also keep per-zone query statistics, graphed in each server's Stats tab. Both are off by default and BIND9 only; dnstap is not available on the UBI (OpenShift) image.
  Screenshot: none — an options card and a table that need live query traffic to show anything
