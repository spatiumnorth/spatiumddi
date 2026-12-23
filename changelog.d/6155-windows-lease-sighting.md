### Fixed

- A device that left no longer reads as present until its Windows DHCP lease expires. A poll that lists an unchanged lease no longer counts as seeing the device: the lease, its address and its MAC history are stamped when the lease is new or the server renewed it. A device now reads as seen at its last renewal, about half the lease time apart, so a presence window shorter than that reads it as away. Reserved and unlimited leases show no renewals and need a ping, ARP or SNMP sighting (#6155).
