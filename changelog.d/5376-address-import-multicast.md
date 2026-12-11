### Fixed

- The IPAM address import no longer writes endpoint rows into a multicast subnet: the preview reports every row as an error and the commit refuses with the same 422 as Allocate IP (#5376).
