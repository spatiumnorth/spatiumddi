### Fixed

- The DNS agent's pending-ops page no longer scans every op a server has ever applied: a partial index on pending ops lets it read only the queue, so large installs keep converging (#5317)
