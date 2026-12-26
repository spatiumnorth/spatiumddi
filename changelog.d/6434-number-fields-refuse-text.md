### Fixed

- **A number box that holds something else is now refused instead of saved as blank or changed (#6434).** An MTU typed as "9k" was saved as the default, and an RTP payload type pasted as "96 L24/48000" was saved as none. The same applied to a multicast port range and bulk-allocate start, a BACnet device's vendor ID, max APDU, network number and UDP port, a DNS server's two ports, and a firewall rule's sequence and ports: a rule whose ports read "80 443" was saved with no ports, which matches every port. Check firewall rules you meant to limit to ports.
