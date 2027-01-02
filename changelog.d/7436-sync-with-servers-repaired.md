### Fixed

- **A group's Sync with Servers says which records it repaired (#7436).** A
  run that repaired records an earlier version had stored damaged showed only
  zeros. The result now counts them, in total and per zone, also for zones
  without an error, and so do the audit entries of the sync.
