### Fixed

- OPNsense 26.7 interfaces now mirror: that release reports addresses as `"ipaddr": "10.251.0.1/24"` with no `subnetbits`, which the mirror used to drop, so no interface or subnet was ever created. The prefix is now read from `ipaddr` (IPv4 and IPv6) and the bare host address is recorded; an explicit `subnetbits` still takes precedence (#5678).
