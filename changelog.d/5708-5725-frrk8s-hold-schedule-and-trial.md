### Fixed

- Appliance with MetalLB in BGP mode: an older image scheduled from Fleet's "Schedule OS upgrade", and an upgrade trial that is not committed and reverts to 1.0.3 on the next reboot, no longer leave `frrk8s.external: true` for 1.0.3 to trip over. The node keeps `external: false` from the schedule, or until the trial slot is committed, so 1.0.3's MetalLB chart installs and the control-plane VIP does not stay dead. While held, an IPv4 VIP rides MetalLB's own speaker and an IPv6 VIP is not announced (#5708, #5725).
