### Fixed

- The Proxmox mirror now records every address on a VM's or container's network card. A VLAN interface or a labelled address no longer replaces the card's own address, which then read as free. When two machines have the same address, it now goes to one that reports it over one that only has it configured, then to the lowest VM id (#7011).
