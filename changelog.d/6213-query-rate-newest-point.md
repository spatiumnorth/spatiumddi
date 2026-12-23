### Fixed

- **The newest point of the DNS query rate and DHCP traffic charts no longer drops to zero while traffic goes on** (#6213). A minute the agent had not reported its counters for yet was drawn as a minute without traffic, and a DNS server's Stats tab also showed the newest five-minute point far too low. The same minute is now left out of the Assistant's rate tools and the InfluxDB export.
