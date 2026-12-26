### Fixed

- IPAM: creating, deleting or allocating an address at the same moment as a subnet or block resize, a block move, a block create that takes blocks under it, a subnet allocation or a gateway change could end in a server error with one of the two changes rolled back. They now wait for each other, and answer 423 after 20 seconds (retry) (#6448).
