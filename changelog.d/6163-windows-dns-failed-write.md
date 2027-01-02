### Fixed

- **A refused Windows DNS write no longer loses the old records** ([#6163](https://github.com/spatiumnorth/spatiumddi/issues/6163)). If Windows refuses any value of a new record set, the previous records are put back and the failure is reported. Writes run one at a time on the server, so two changes to one name at once cannot empty it, and a name with many values, a long zone name or a bulk edit is no longer limited by the Windows command line.
