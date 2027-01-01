### Fixed

- **Populate from DNS no longer fails as a whole when one of its addresses is
  taken while it runs (#7586).** That address is listed and left alone, and
  the others are stored.
