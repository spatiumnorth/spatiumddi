### Fixed

- **After a restore the DNS servers serve the restored records (#7319).**
  In a DNS server group without views, BIND9, PowerDNS and Technitium went
  on answering with the records from before the restore. The console called
  every zone in sync, and "Sync with server" copied those records back into
  the restored database. Every server with an agent now writes its zones
  again, at a later serial, so that secondaries follow. Until a server says
  that it serves the restored zone, the zone does not read as synced and
  "Sync with server" refuses it. Records that clients wrote to a zone
  themselves (dynamic updates) stay as the servers last reported them.
  Servers without an agent (hosted providers, Windows DNS, Technitium
  through its API) are still sent nothing. The answer of the restore now
  names them and says what to do. If you restored a backup with an earlier
  release and a server still has the old records, restart its DNS agent. An
  upgrade does that too.
- **PowerDNS writes all its zones without waiting for each NOTIFY (#7319).**
  Where PowerDNS had no resolver that answered, it took 10 seconds more for
  each changed zone that sends a NOTIFY. After a restore every zone is
  changed. All the NOTIFYs together now take 10 seconds at most, after the
  last zone is written.
