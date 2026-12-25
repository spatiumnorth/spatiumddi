### Fixed

- After a RAID1 install the installer restarts the machine at once. It waited up to 90 seconds for the new mirror's first resync, which now carries on after the restart. The appliance also finishes the resync of the second OS slot at boot, instead of leaving it until the next upgrade writes there. (#6336)
