### Fixed

- Updating a commercial DDI mirror target with an explicit `null` for `name` (or another field that cannot be cleared) now answers 422 instead of a 500 (#5803).
