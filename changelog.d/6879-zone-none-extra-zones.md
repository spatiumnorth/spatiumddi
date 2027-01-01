### Fixed

- **DNS Zone "None" no longer drops extra zones or aliases without saying so** (#6879). Allocate IP does not offer extra zones beside None, and the API answers 422 to the combination.
