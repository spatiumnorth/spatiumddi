### Fixed

- Appliance with MetalLB in BGP mode: an older image scheduled from Fleet's "Schedule OS upgrade", and an upgrade trial that never commits and reverts on the next reboot, no longer leave `frrk8s.external: true` for 1.0.3 to trip over. The node now keeps `external: false` from the schedule, or for the whole trial, until the reboot or the commit, so 1.0.3's MetalLB chart installs and the control-plane VIP does not stay dead (#5708).
