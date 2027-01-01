### Fixed

- **The refusal to merge two subnets that both have DHCP no longer says to "delete or relocate" the extra scope** (#7402). A scope cannot be moved, and deleting it takes its reservations' addresses and DNS names with it. The refusal now says that the other scopes' pools and settings are lost, names the way that keeps the reserved addresses and their names, and says what that way loses. The answer for a scope still in the Trash says what deleting it permanently costs.
