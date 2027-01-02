### Fixed

- **DHCP HA lease counts** (#7248): the voice lease count alert, the daily
  Copilot digest and the audit row of a deleted scope counted every lease once
  per member of an HA pair. Each lease is now counted once. **Upgrade note:** if
  you run DHCP HA, check the threshold of your "voice lease count below" alert
  rules; a threshold set against the doubled numbers now fires twice as early.
