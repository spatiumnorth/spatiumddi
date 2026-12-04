### Fixed

- The DHCP agent now notices a second IPv4 address added to, or removed from, an interface Kea already serves, and reloads Kea so it opens or closes its socket on that address instead of waiting for an unrelated change. An address added with a label (`eth0:1`) counts as an address of its device (#5072).
