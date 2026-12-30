### Fixed

- **A change that had to wait no longer undoes a newer one (#7083).**
  For hosted providers, Windows DNS and the Technitium API driver, a
  change retried after a provider error was replayed as it had been
  queued, so it could bring back an old value, remove a record made
  again, or empty a healthy DNS pool. A retried change now sends what
  SpatiumDDI lists for that name and type at that moment, and the older
  waiting changes of the name are marked `superseded`. Changes that were
  already waiting at the upgrade are treated the same way. A value added
  at the provider by hand is left alone, except at Cloudflare and Windows
  DNS, which write the whole set of a name and type, as they already did. What an older version
  had already sent wrongly stays until the record is saved again or
  *Sync with Servers* is run.
