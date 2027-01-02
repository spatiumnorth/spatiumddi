### Fixed

- The Looking Glass agent long-poll no longer rebuilds the collector's whole config bundle from the database on every idle tick of every parked collector. A cheap version key (one query fingerprinting the collector and its peers, minus the session state the collector reports back) now decides whether to rebuild, the content ETag still decides what ships, and a rebuild is forced at least every five minutes regardless (#1109).
