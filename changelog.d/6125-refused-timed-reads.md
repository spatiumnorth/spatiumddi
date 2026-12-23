### Fixed

- **A refused view no longer keeps asking and filling the audit log
  (#6125).** With a role that could read DNS groups but not zones or
  records, a DNS server window's Zones tab asked again every 30 s and its
  Sync tab every 15 s, writing a denied audit row each time. They now stop
  at the first refusal, as do the other timed views a restricted role can
  open: a zone's pools and scheduled changes, the DNS Pools, Alerts, New
  Devices and UniFi controller pages, the DNS and DHCP traffic cards,
  Platform Insights containers and the appliance list in a wake schedule.
