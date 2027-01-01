### Fixed

- **Windows DHCP: a scope without a dynamic pool no longer hands out the whole
  subnet (#7385).** A scope saved without a pool, or whose last dynamic pool
  was deleted or changed to excluded, is now excluded as a whole on the
  Windows server, so only devices with a reservation get an address. A scope
  an earlier release wrote this way is corrected by saving it again; if a
  sync has listed the whole range as a pool, delete that pool.
