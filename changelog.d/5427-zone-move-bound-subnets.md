### Fixed

- Move zone to another server group now refuses (and the preview says so, naming the subnets) while IPAM subnets are bound to the zone, instead of leaving their reverse zones and PTRs in the old group and letting the next address create a duplicate reverse zone in the new one (#5427).
