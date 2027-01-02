### Fixed

- **Moving the Redis master on purpose no longer loses writes (#7033).**
  A rolling upgrade moves the Redis master off a node before it drains
  that node, and removing control-plane nodes moves it to one that
  stays. For about ten seconds the old master went on as if nothing had
  happened. Whoever was connected to it got an `OK` for every write, and
  those writes were gone afterwards: background jobs, locks, counters.
  Now the writes wait while the master is moved, for about three to five
  seconds, and the old one follows the new one at once. The first
  rolling upgrade to this release still moves the master the old way,
  because the release before it runs that upgrade.
