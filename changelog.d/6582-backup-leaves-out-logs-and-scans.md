### Changed

- **A backup leaves out the logs, the metric samples and the scan history,
  as the console and the guide say, so they start empty after a restore
  (#6582).** Every archive held the DNS query log, the DHCP activity log,
  the DNS and DHCP metric samples, the agents' ingest receipts and the
  nmap scan history. The query log shows which client asked for which
  name, and it was in the "Exclude secrets" archives made for support too.
  New archives have none of these. With 100,000 made-up rows in the query
  log, an archive went from 5.2 MB to 0.1 MB.
  A full restore also empties them on the install it runs on. The restore
  dialog now names what the archive does not have before you apply it, and
  the result names it again. The safety dump taken before a restore and the
  snapshot taken before an upgrade still hold everything.
  Every archive, an "Exclude secrets" one too, still shows which device had
  which address and when (DHCP leases and their history, MAC history, ARP
  and MAC tables) and, if DNS threat analytics is or was on, names that
  clients asked for: in the blocked lookups of the last 30 days, in the
  threat scores and in the alerts on them.
  An address whose profile scan was left out shows no active profile after a
  restore, and automatic profiling scans it again only when the subnet's
  refresh window (30 days unless changed) has passed. **Re-profile now** in
  the address's details starts a scan at once.
  To have them in an archive, tick **Include logs, metric samples and scan
  history** on the Manual tab, or send `whole=true` to
  `POST /api/v1/backup/create-and-download`. Backups to a destination have
  no such setting.
  An archive made by an earlier release restores as before, with everything
  in it. The other way round, an earlier release that is made to restore a
  newer archive refuses one in which an address has a profile scan, and
  changes nothing.
