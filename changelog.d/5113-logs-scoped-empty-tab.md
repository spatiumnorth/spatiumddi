### Fixed

- Logs: a user whose `read` on `server` is scoped to specific servers is no longer told the logs are empty or not set up when the cause is their access. DNS Threat says the user may not see DNS threat analytics instead of "No data to score yet" (and no longer shows the RPZ and muted-client empty states), Event Log and DHCP Audit say the Windows read was refused instead of "No Windows servers configured", and DNS Queries / DHCP Activity say the user's access covers no server of that kind instead of "No DHCP servers using a SpatiumDDI agent" (#5113).
