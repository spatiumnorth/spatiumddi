### Fixed

- Moving a block to another IP space now takes its active subnet holds with it,
  and the move preview counts them. Before, a held CIDR could be taken in the
  new space while the old space still refused it. A move whose subnets or holds
  would overlap a hold in the target space is now refused. (#5997)
