### Fixed

- **A DNS or DHCP agent's counters are kept when they arrive together with
  its heartbeat** (#6645). Both write the row of the same minute. A counter
  report that came while the heartbeat was being stored was refused with a
  409, and the agent threw it away: the minute showed no traffic, and packets
  dropped in it never reached the "DHCP packets dropped" alert. The report is
  now added to the row.
