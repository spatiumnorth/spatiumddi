### Changed

- Turning off TLS verification on an integration, or changing its CA bundle, asks for its stored credential again, the way changing its address already does. This covers the integration mirrors, the commercial DDI mirror, InfluxDB targets, Windows DNS and DHCP credentials, FortiGate DHCP, Technitium, LDAP providers, and connection tests that use a stored credential. Turning verification on asks for nothing.
