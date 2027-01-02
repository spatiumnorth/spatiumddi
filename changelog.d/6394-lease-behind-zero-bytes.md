### Fixed

- **The first DHCP lease after a power cut is no longer lost at Kea's next restart.** The cut could leave the lease file ending in zero bytes, Kea wrote its next lease on the same line and discarded it at the following start, and the address could be given to a second device. The DHCP container now ends that line before it starts Kea (#6394).
