### Fixed

- **An address that a firewall leases is not offered as free (#7040).** The
  mirrors of FortiGate, Palo Alto and Meraki left out a leased address when
  IPAM had a row for it already, also one that read `available`, as a deleted
  DHCP reservation leaves it. IPAM went on offering that address, and Allocate
  IP could give it to a second machine. Such a row takes the lease now. A name
  or a description that a person gave it stays, and it reads `available`
  again when the lease ends. After the upgrade the first sync puts the rows
  right that are there. A row that is in use is left alone, as before.
