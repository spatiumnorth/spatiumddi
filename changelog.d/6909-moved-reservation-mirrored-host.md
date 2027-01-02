### Fixed

- A DHCP reservation that carries a mirrored host's own name or MAC, moved to another address and then deleted, no longer leaves that address reading as the host, with its A and PTR records. The address is free again; a reservation that took over an address a person had entered still takes that entry along (#6909).
