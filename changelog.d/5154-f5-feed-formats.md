### Added

- The firewall block-list feed URL now serves F5 BIG-IP formats: add `?format=f5-afm` for an AFM IP Intelligence feed list (`ip,prefixlen,bl,category`, optional `?category=`) or `?format=f5-datagroup` for an LTM external data group of type `ip` (`host` / `network` lines). IPv4 and IPv6, same token auth, empty feed gives an empty file. The Firewall Feeds URL dialogs have a format picker with where-to-paste hints, and INTEGRATIONS.md has the BIG-IP how-to. (#5154)
