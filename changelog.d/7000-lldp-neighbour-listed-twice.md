### Fixed

- **A switch that lists one LLDP neighbour twice can be polled** ([#7000](https://github.com/spatiumnorth/spatiumddi/issues/7000)). Some switches, Aruba CX among them, do that, and the database refused the second entry, which ended the whole SNMP poll. The newest entry is now stored. The same applies to one address in the ARP table of two interfaces on a device that creates discovered addresses.
