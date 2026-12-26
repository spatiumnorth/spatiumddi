### Fixed

- The Helm chart no longer replaces a `0` with the default in `beat.fastRescheduleSeconds`, `worker.terminationGracePeriodSeconds`, `migrate.ttlSecondsAfterFinished`, and the `podDisruptionBudget.maxUnavailable` and `minAvailable` of a `dnsAgents` or `dhcpAgents` server. Before upgrading, check for a `0` in your values: it now takes effect, and `maxUnavailable: 0` blocks node drains. ([#6101](https://github.com/spatiumnorth/spatiumddi/issues/6101))
