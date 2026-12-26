### Fixed

- **A device policy's options now win over the scope's (#6540).** A policy
  setting a DNS server applied its lease time but not the server on any
  scope or pool that set DNS servers of its own. The devices it matches now
  get the policy's options there too. A host reservation's own option still
  wins. Where several policies set one option, the lower priority number
  wins.
