### Fixed

- **Deleting a DHCP reservation no longer says an address's DNS aliases go to the Trash when they stay (#6712).** A reservation that had taken over a named address gives it back to the earlier host, aliases and all, but the delete dialog listed them as going to the Trash. The scope delete dialog no longer counts them either. A reservation with an address of its own still lists its aliases.
