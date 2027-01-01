### Fixed

- **A node no longer runs out of file watchers (#6610).** Linux allows
  root 128 of them (inotify instances), and the nodes of a three-node
  cluster held 105 to 128 at rest. Each host setting depends on one: the
  timezone, NTP, the firewall, SNMP, SSH and others. When none was free at
  the moment such a setting had been applied, every later change of it
  reached the other nodes and not this one, until that node rebooted.
  Following a container's log broke off there as well. A node now allows
  8192. And when such a watch has failed all the same, the next change
  starts it again and arrives within a minute.
