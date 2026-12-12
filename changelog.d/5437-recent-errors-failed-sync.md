### Fixed

- **Integrations dashboard lists an ordinary failed sync (#5437).**
  "Recent reconciler errors" read only audit error rows, which a
  sync that fails and returns never writes, so only crashes and the
  DDI mirror appeared. It now also lists each enabled target of an
  enabled integration whose last sync failed, once per target.
