### Fixed

- **Deleting a record at Hetzner no longer takes a value made there by hand at the same name** ([#7328](https://github.com/spatiumnorth/spatiumddi/issues/7328)). The delete set the whole name and type to what SpatiumDDI holds. It now removes its own value only, as at the other hosted providers. Adding or editing a record still sets the name and type to SpatiumDDI's values.
