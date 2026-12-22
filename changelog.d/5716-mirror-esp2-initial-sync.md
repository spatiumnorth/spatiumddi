### Fixed

- Appliance installer: a mirrored (RAID1) install now copies the boot menu to the second disk's ESP at install time. The sync used to fail every time (a duplicated unmount, and `spatiumddi-esp-sync` died when `/var/log/spatiumddi` did not exist yet), leaving the second ESP without `grub/grub.cfg` until first boot; post-install verification now checks the second ESP and reports a failed copy on the Done screen instead of "all checks passed" (#5716).
