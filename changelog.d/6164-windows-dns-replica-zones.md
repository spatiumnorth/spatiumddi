### Fixed

- **Sync no longer imports Windows secondary, stub and forwarder zones as primary zones, and deleting a zone never removes one of them from Windows** ([#6164](https://github.com/spatiumnorth/spatiumddi/issues/6164)). A zone an earlier version imported this way stays listed as primary: Sync names it and leaves it alone, and deleting it in SpatiumDDI keeps it on the server.
