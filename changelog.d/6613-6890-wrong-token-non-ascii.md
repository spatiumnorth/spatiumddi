### Fixed

- **A wrong token holding a non-ASCII character is refused, not answered with a 500.** This covers the upgrade image download, the firewall feed poll, the image mirror and the appliance poll and heartbeat ([#6613](https://github.com/spatiumnorth/spatiumddi/issues/6613), [#6890](https://github.com/spatiumnorth/spatiumddi/issues/6890)).
