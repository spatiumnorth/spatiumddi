### Fixed

- A restore drill now holds a Postgres advisory lock on its scratch database from before it is created until after it is dropped, and the orphan reaper skips any database whose lock is held, so a reaper sweep landing during the drill's own DROP no longer drops it or logs a false "drills that were killed before cleanup" warning. The reaper also ignores a candidate that has since been dropped.
