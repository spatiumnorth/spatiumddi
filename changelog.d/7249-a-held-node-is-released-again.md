### Fixed

- **A node whose upgrade failed no longer stays cordoned because of one
  failed request (#7249).** When a step of a rolling upgrade fails, the
  run uncordons the node and ends the database's maintenance window. It
  tried each of them once. If the API server did not answer at that
  moment, the node stayed held until somebody released it by hand. The
  run now tries again, for up to one minute, and only while it still
  holds the upgrade Lease. The check after a finished node had the same
  fault: a single 403, which an API server gives for a moment after its
  start, ended the whole run. It is now asked again, twice.
