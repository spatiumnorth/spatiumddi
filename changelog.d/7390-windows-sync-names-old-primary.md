### Fixed

- **DNS, Windows: Sync with Servers names a forward, stub or secondary zone that the server holds as a primary zone** ([#7390](https://github.com/spatiumnorth/spatiumddi/issues/7390)). A version before 1.1.2 made an empty primary zone for such a zone, which answers "no such name", and the sync said nothing of it. It now reports a push error for each and reads nothing from that zone. Nothing is changed on the Windows server.
