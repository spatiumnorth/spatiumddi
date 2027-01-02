### Fixed

- Moving a zone into a BIND9 group, or putting a first BIND9 server into a group, is now refused while a primary zone holds a name BIND9 does not load, such as a host `print_server`. The records are named. Before, the move went through and BIND9 answered SERVFAIL for every name of the zone ([#7387](https://github.com/spatiumnorth/spatiumddi/issues/7387)).
