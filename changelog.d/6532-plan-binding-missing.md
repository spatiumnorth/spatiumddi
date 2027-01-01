### Fixed

- An IPAM plan naming a VLAN or DHCP server group that does not exist, or that
  was deleted after the plan was saved, validated as fine and then failed to
  apply with "Internal Server Error". Validate now reports it on the node, and
  apply refuses the plan with the same conflict. A tenant user, who cannot use
  VLANs or DHCP server groups, gets that answer for any such id (#6532).
