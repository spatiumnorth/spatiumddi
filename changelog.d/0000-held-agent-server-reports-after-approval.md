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
  availability state are not updated. Renewals are not seen either, so a
  lease already listed that runs out meanwhile is removed from IPAM, with
  its DNS records, until the approval. The agent keeps the lease reports
  and sends them after the approval. What it keeps is limited by
  `AGENT_SPOOL_MAX_BYTES`, activity logs older than 24 hours are dropped,
  and DISCOVER rates older than 15 minutes are dropped.
