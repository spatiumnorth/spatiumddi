### Fixed

- The Proxmox mirror now records every address on a VM's or container's network card. A VLAN interface or a labelled address no longer replaces the card's own address, which then read as free (#7011).
