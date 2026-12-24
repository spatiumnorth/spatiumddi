### Fixed

- **Deleting many addresses no longer slows down with the size of the install, or fails at the database's 30 s limit** ([#6277](https://github.com/spatiumnorth/spatiumddi/issues/6277)). Four columns that point at an address or a DNS record had no index, so each deleted row read a whole table. The upgrade adds the indexes without blocking writes, and a permanent bulk delete and the orphan purge send their deletes in batches.
