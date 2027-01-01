### Security

- **The DNS images require BIND 9.20.30, PowerDNS 5.0.10 and dnsdist
  2.0.12 (#1811).** They are the releases that fix ISC's October 2026
  advisories for BIND and PowerDNS advisories 2026-13, 2026-14 and
  2026-15. The 1.1.0 images already contain these versions, because a
  build takes the newest Alpine package; raising the minimum means no
  build can use an older one.
