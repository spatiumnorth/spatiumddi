### Fixed

- **A rolling upgrade gets past the 403 of an API server that has just
  started (#7149).** For a moment after its start a Kubernetes API server
  refuses every service account with a 403. We saw 0.4 seconds at most. A
  plan made right then was refused with "node list returned 403", or was
  made without the maintenance window of the database, and a run could
  fail at the next node. SpatiumDDI now asks again, twice, three seconds
  apart. A 403 that stays is still reported in the same words, a few
  seconds later.
