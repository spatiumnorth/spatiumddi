### Fixed

- **A DHCP change no longer fails because an agent's heartbeat came at the
  same moment** (#6717). After a change the agents report the new set of
  subnets they serve, and such a heartbeat took the rows of the DHCP servers
  in another order than the change did. PostgreSQL then cancelled one of the
  two: the scope that was just being saved was answered "Internal Server
  Error" and not stored, or the heartbeat was lost. Both now take the rows in
  one order, and so do an agent's registration, an edit or delete of a DHCP
  server and a server's move to another group. Windows DHCP and FortiGate
  servers are left out of it, so a DHCP change no longer waits for a running
  Sync Leases either.
