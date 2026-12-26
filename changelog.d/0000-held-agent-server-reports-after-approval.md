### Changed

- **A DNS or DHCP agent server waiting for approval now only registers,
  polls and heartbeats.** Before, it was refused its config but the control
  plane still took what it reported, and queued record changes for it. Its
  other requests are now answered `425 Too Early`, no record change is
  queued for it, and approving a DNS server makes it render its zones again
  from the database.
  A DHCP server can be held while it is serving, when its agent comes back
  with a new identity. It goes on answering clients with the config it
  has, but until you approve it, its new leases do not appear in IPAM, no
  DNS records are made from them, and its logs, metrics and high
  availability state are not updated. The leases already known stay as they
  are, with their IPAM rows and DNS records, also past their expiry: until
  you approve the server (or delete it) they are not aged out, so a server
  that is never approved keeps them. In a server group, a lease that an
  approved partner has reported since follows the partner's reports. The
  agent keeps the lease reports and sends them after the approval, and for
  one hour after it nothing of that server's is aged out, so it can catch
  up. What it keeps is limited by
  `AGENT_SPOOL_MAX_BYTES`, activity logs older than 24 hours are dropped,
  and DISCOVER rates older than 15 minutes are dropped.
