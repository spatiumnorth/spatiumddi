### Added

- DNS and DHCP update audit rows now record the previous value next to the new one, for exactly the fields that changed (records, zones, views, server groups and options, TSIG keys, DHCP scopes, pools, static assignments, servers, client classes, PXE profiles and more), so a later revert or field history has the data. Secrets are never stored, only a `<field>_set` flag.
