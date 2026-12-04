### Added

- The appliance installer can put `/var` on a separate disk: the OS disk keeps the boot partition, STATE and both A/B slots, and a second disk of at least 20 GiB holds `/var`; the OS disk then needs only 20 GiB instead of 32 (opt-in; picker question and `var_disk:` preseed key, refused with a RAID1 mirror, the OS disk, an undersized or in-use disk). "Keep /var and STATE" works on a split install. (#3311)
