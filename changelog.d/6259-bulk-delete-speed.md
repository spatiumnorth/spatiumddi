### Fixed

- **A permanent delete of thousands of addresses no longer holds up everyone else for minutes** ([#6259](https://github.com/spatiumnorth/spatiumddi/issues/6259)). The bulk delete and the orphan purge now work on the whole selection at once and write their audit entries last, so other writes and logins wait seconds, not minutes. Each address still has its own audit entry.
