### Fixed

- The DHCP server group dialog's HA Hook Tuning box no longer calls the default of 5 for Max Unacked Clients "Kea's documented" one: Kea documents 10, so the box now names it (with the 2 s Heartbeat Delay) as SpatiumDDI's own choice. Rendered config is unchanged.
