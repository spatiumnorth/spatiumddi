### Fixed

- **A refused Windows DNS write no longer loses the old records** ([#6163](https://github.com/spatiumnorth/spatiumddi/issues/6163)). If Windows refuses any value of a new record set, the previous records are put back and the failure is reported.
