### Fixed

- On a DHCP server with the bonding driver loaded, or with an interface that is down, L2 sniffing, DHCP fingerprints, the Router Advertisement watch and the DISCOVER watch now read the interfaces that are up when set to `any`, instead of recording nothing. A sniffer that cannot open, or stops, now says so in the agent's log (#6146).
