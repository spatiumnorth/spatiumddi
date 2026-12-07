### Fixed

- **Six console notes no longer tell a read-only user to use a control
  they are not offered (#5391).** The DNS Encrypted transports
  certificate pointer, the FortiGate page's block-list feed note, the
  Stale IPs intro, an address's Device profile and Reputation empty
  lines, and the "GitHub unreachable" release-check note each said to
  upload a certificate, create a feed, delete a row, run a scan, enable
  lists or turn the check off. Each now keeps the instruction for a
  user who may follow it and otherwise says who may (write permission
  on the certificate store, a superadmin, write permission on the
  subnet, the address or DNS blocklists).
