### Fixed

- **A change that had to wait no longer undoes a newer one (#7083).**
  For hosted providers, Windows DNS and the Technitium API driver, a
  change retried after a provider error was replayed as it had been
  queued, so it could bring back an old value, remove a record made
  again, or empty a healthy DNS pool. A retried change now sends what
  SpatiumDDI lists for that name and type at that moment, and the older
  waiting changes of the name are marked `superseded`. Changes that were
  already waiting at the upgrade are treated the same way. A delete that waited leaves a
  value added at the provider by hand alone. An edit or an added value
  that waited removes it at Cloudflare, DigitalOcean, Linode and Vultr,
  as every change there does (#7075), and Windows DNS writes the whole
  set of a name and type, as it already did. What an older version had
  already sent wrongly stays. Compare the zone's *Drift* tab and change
  the record, for example its TTL: saving it untouched sends nothing.
  *Sync with Servers* makes a missing record again, but also takes an old
  value over beside the new one, so delete that one afterwards.
