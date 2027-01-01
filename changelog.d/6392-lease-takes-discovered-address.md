### Fixed

- A device whose address a discovery sweep, the SNMP ARP poll or the L2 sniffer saw first now gets its lease's IPAM row and DNS name. A `discovered` address that an operator has put anything on (a name, a description, tags and so on) is still left as it is ([#6392](https://github.com/spatiumnorth/spatiumddi/issues/6392)).
