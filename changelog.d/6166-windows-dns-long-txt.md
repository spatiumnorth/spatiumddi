### Fixed

- **TXT records over 254 characters work on Windows DNS** ([#6166](https://github.com/spatiumnorth/spatiumddi/issues/6166)). They are published as several strings, and reading a zone returns every string, not only the first. A value an earlier version stored cut to its first string is repaired from the server by Sync with Servers or the scheduled pull, and an edit of another value at the same name keeps the server's full text.
