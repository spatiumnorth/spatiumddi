### Fixed

- **TXT records an older release cut or joined at a hosted provider**
  ([#7309](https://github.com/spatiumnorth/spatiumddi/issues/7309)). At Azure
  DNS and Hetzner, a record stored as one text that is served in several strings
  no longer reads as "Behind" or is written again on every sync. At Route 53,
  Sync with Servers no longer changes the bytes served for a value with codes
  such as `\251` that an older release stored, and names a record it has to leave
  unsent. Deleting one of two records with the same text, while the provider
  could not be reached, no longer takes the other one with it. Upgrade note: look for two TXT
  records with the same text at one name, which Drift does not show. Sync with
  Servers now names the ones it can tell in a note on its result, for instance
  a cut `"v=DMARC1;" "p=reject"` beside `v=DMARC1; p=reject` at Google Cloud
  DNS. Nothing is removed for you: delete the one you do not want.
