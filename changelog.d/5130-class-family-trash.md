### Fixed

- DHCP: changing a client class's address family now refuses while a pool in the Trash (or in a scope in the Trash) is restricted to it, naming the pool, its scope and its Trash state and saying how to clear it (purge the scope, or restore it and clear the pool's class), instead of letting the change through and refusing the later scope Restore (#5130).
