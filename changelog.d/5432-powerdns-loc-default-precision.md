### Fixed

- PowerDNS: a LOC record whose size and precisions are the defaults (such as `37 23 30.900 N 121 59 19.000 W 7m`) is now served; the agent always sends all three values in the form PowerDNS accepts (#5432).
