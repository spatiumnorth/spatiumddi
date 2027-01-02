### Fixed

- **A Windows conditional forwarder is imported with its forwarders** ([#6161](https://github.com/spatiumnorth/spatiumddi/issues/6161)), instead of as a forward zone with none. One whose forwarders cannot be read is left out and named. A zone imported empty by an earlier version needs its forwarders added by hand.
