### Fixed

- **Appliance: on a mirrored node missing its first disk, the slot status and rollback work without restarting the api** ([#5972](https://github.com/spatiumnorth/spatiumddi/issues/5972)) — the api and supervisor could start before the surviving disk's ESP was mounted and never saw it, so rollback was refused because the active slot could not be detected. k3s now starts after that mount, and both pods also see an ESP mounted later, including by hand.
