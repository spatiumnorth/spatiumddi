### Fixed

- **Resizing a subnet no longer makes the DHCP server forget its leases ([#6867](https://github.com/spatiumnorth/spatiumddi/issues/6867)).** After Resize, or a merge, clients that renewed were refused and got another address or none, and a reserved client lost its address until the old lease ran out. Each scope now keeps the number Kea files its leases under, so clients keep their address and take the new netmask at their next renewal. Nothing changes in Kea at the upgrade. Upgrade your DHCP agents before you resize: an agent on an older release still forgets the leases.

### Migrations

- `b4e1c7a92d35` adds `dhcp_scope.kea_subnet_id`, filled with the number Kea
  already knows each scope by.
