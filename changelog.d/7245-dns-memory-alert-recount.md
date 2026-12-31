### Fixed

- **The DNS memory alert no longer counts every block list entry each minute.** The counts are kept until an entry or an exception changes, so large block lists stop loading the database while nothing changes. A migration adds a small table and two database triggers that record a change. ([#7245](https://github.com/spatiumnorth/spatiumddi/issues/7245))
