### Fixed

- In a DHCP pair, an address that went from one device to another while one server was away no longer stays taken on the returning server's lease list. Its grant of the address to the second device now ends the first device's lease there, so the IPAM row and DNS records go when the address is given back, and a device that moved on keeps its name ([#6391](https://github.com/spatiumnorth/spatiumddi/issues/6391)).
