### Fixed

- A reverse zone that SpatiumDDI could not create on an agentless DNS server (Windows DNS with credentials, Technitium API, cloud DNS) is no longer only a log line. Creating, updating or resizing the subnet, the reverse-zone backfill, plan apply and the imports answer with the server's refusal, and the zone's page and Sync DNS show it until a retry succeeds. The server's name and error are shown only to a caller who can read the DNS zone or its group (#6157).
- A PowerShell error from a Windows DNS or DHCP server now shows its message and then its `FullyQualifiedErrorId` (for example `WIN32 1722`, RPC server unavailable). The script position and `CategoryInfo` lines are gone; they pushed the cause past the length limit.
