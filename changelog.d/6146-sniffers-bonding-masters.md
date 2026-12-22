### Fixed

- On a DHCP server with the bonding driver loaded, L2 sniffing, DHCP fingerprints, the Router Advertisement watch and the DISCOVER watch now read the real interfaces when set to `any`, instead of recording nothing. A sniffer that cannot open, or stops, now says so in the agent's log (#6146).
