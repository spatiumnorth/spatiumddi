### Fixed

- **TXT records over 254 characters work on Windows DNS** ([#6166](https://github.com/spatiumnorth/spatiumddi/issues/6166)). They are published as several strings, and reading a zone returns every string, not only the first.
