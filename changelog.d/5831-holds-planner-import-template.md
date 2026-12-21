### Fixed

- The Subnet planner, Import subnets and a block template's child carve now refuse a subnet inside an active hold, as New Subnet does: the planner's validation names the hold as a conflict (Apply stays disabled), the import preview marks the row as an error and its commit leaves it out, and the template carve refuses the child with the hold's words The DHCP, NetBox and phpIPAM imports refuse a held CIDR as well (#5831).
