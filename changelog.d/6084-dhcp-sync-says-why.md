### Fixed

- **The DHCP sync dialog says why there is nothing to sync** ([#6084](https://github.com/spatiumnorth/spatiumddi/issues/6084)). A subnet with a scope whose server group has no server now reads that way, naming the group, instead of "No DHCP scopes are attached to this subnet". A scope or server list that was refused or could not be loaded says so, and the dialog shows that it is still checking while they load.
