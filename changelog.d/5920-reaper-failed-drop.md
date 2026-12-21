### Fixed

- The restore-drill orphan sweep no longer reports (or logs) a scratch database as reaped when the DROP failed; the failure is logged and the database is left for the next sweep.
