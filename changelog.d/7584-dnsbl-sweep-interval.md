### Fixed

- **The DNS blocklist Sweep interval now decides when the lists are asked
  (#7584).** The sweep is considered every hour and runs once the interval
  has passed since the last one. Before, it ran every day at 04:30 whatever
  the field said.
