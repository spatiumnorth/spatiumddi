### Fixed

- **ACME DNS-01: sending one of the two values again no longer deletes the other** ([#7230](https://github.com/spatiumnorth/spatiumddi/issues/7230)): `POST /acme/update` made room for a value that was already there, so a wildcard order that repeated one call lost its other value and failed at the CA. A value sent again is now left where it is and counts as the newer of the two.
