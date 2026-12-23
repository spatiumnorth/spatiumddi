### Fixed

- **A DHCP server that is starting no longer refuses renewing clients.** For a moment after its container started, Kea answered with no subnets loaded, so a device renewing its lease just then got a DHCPNAK, dropped its address and had to ask again. Kea now answers nobody until the agent has applied a configuration, so the device simply retries. A first configuration that Kea refuses no longer stays on disk either, where the next container restart would make Kea exit on it ([#6308](https://github.com/spatiumnorth/spatiumddi/issues/6308)).
