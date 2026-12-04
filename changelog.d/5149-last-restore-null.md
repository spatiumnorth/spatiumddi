### Fixed

- Administration → Backup no longer logs a failed request and a console error on every visit to an install that has never restored: `GET /backup/restore/last` now answers `null` instead of 404 when no restore is recorded (#5149).
