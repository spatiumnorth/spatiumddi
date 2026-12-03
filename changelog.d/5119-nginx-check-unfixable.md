### Fixed

- **The nginx fixed-version check no longer refiles for an entry nothing
  fixes (#5119).** An old entry that upstream lists with no fixed release
  kept the check reporting every pin, because the live page omits the
  rating the check relied on to skip it. The check now skips any entry
  whose fixed list is "none" and prints each one it skipped.
