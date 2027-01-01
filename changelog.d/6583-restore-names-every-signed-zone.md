### Fixed

- **After a restore the console names every DNSSEC-signed zone whose keys
  are not in the backup, also those on BIND9 and Technitium (#6583).** The
  private signing keys are on the DNS server's own disk. A restore that
  comes with a new or emptied server therefore signs with new keys, and
  validating resolvers refuse the zone until its new DS records are
  published at the parent. Only PowerDNS zones were named, so an install
  that signs with BIND9, the default engine, was told nothing. The line now
  covers all three engines, gives the true number of zones (it stopped
  counting at 11), and says that a server that still has its keys needs
  nothing. One name that is signed in two views or two groups counts as two
  zones, each named with its group and view. A selective restore that brings
  back no zones no longer shows the line. The restore dialog and the guides
  say the same, and the DNS guide has the steps ("After a restore or on a new
  DNS server").
