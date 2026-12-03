### Fixed

- IPAM: Allocate IP is no longer drawn disabled for a delegate holding `write` on an address set in the subnet. The set list refuses that delegate, so the console now trusts the grant and leaves the per-address check to the server (#5207).
