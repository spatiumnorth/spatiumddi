### Fixed

- The device presence lookup no longer credits a MAC with a sighting from before it was put on the address. A sweep's time stays on an address when its MAC is changed, and saving an address moved the time of a sighting in its MAC history forward, so a device with a lingering lease that had gone could read as present. ([#6100](https://github.com/spatiumnorth/spatiumddi/issues/6100))
