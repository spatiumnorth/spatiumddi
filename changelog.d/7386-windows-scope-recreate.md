### Fixed

- **Windows DHCP: saving a scope that the server does not have creates all of
  it (#7386).** The exclusions and reservations are sent with the scope, all
  or nothing, where the server got a bare scope before and a later sync
  deleted the reservations in SpatiumDDI. Save now sends the scope when
  nothing was changed.
