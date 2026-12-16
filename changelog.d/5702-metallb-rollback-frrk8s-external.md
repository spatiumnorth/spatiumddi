### Fixed

- Appliance: rolling back from 1.1.0 to 1.0.3 with MetalLB in BGP mode no longer leaves the control-plane VIP dead. Once a switch to a release that predates `frrk8s.external` is accepted (the slot rollback, or a Boot once / default-slot change in Fleet, held until the node actually reboots even after the slot change has landed in grub), the supervisor writes `external: false` into the MetalLB values and stops re-writing `true` until the reboot, so the older chart installs. The VIP is not announced between the switch and the reboot (#5702).
