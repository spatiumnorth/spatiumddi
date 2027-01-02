### Fixed

- **Backups to a Git repository are dated right whatever the server is called** ([#6713](https://github.com/spatiumnorth/spatiumddi/pull/6713)). On a server whose name ends in eight digits, the date was read from the server's name instead of the backup's. With a name like `srv-20240101`, "keep for N days" deleted every backup but the newest; with others, "keep the last N" could keep an older one in place of a newer one.
