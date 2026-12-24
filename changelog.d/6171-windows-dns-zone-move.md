### Fixed

- **Moving a zone off a Windows DNS server no longer destroys records SpatiumDDI never read** ([#6171](https://github.com/spatiumnorth/spatiumddi/issues/6171)). The move is refused, naming them. A zone read that Windows refuses is now reported as an error instead of an empty zone.
