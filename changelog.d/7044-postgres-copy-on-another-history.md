### Fixed

- A database copy could stay stuck for hours after all nodes of a cluster were
  shut down and started again: it ran, but never followed the primary, because
  the two had gone separate ways under the same timeline number. The appliance
  now compares their history files and, when they differ, rebuilds that copy
  from the primary after 10 minutes. (#7044)
