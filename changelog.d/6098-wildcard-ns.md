### Fixed

- An NS record at a wildcard name (`*` or `*.x`) is now refused. BIND rejects the whole zone that holds one, so a new or rebuilt server answered SERVFAIL for every name in it. A record stored before this is left out of the zone by the BIND9 agent and reported on the server, and the name-conformance report lists it; rename or delete it ([#6098](https://github.com/spatiumnorth/spatiumddi/issues/6098)).
