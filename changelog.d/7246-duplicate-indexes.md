### Changed

- **Eleven database indexes that exactly repeated another one are removed.** Writes are cheaper and the database is smaller, most on large block lists. A migration drops them without blocking reads or writes. ([#7246](https://github.com/spatiumnorth/spatiumddi/issues/7246))
