### Fixed

- IPAM import: `POST /ipam/import/preview-json` with a `space_id` that is not a UUID now answers a 422 naming the field instead of a 500 (#5648).
