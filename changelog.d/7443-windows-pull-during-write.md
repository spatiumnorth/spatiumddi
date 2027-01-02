### Fixed

- **Windows DHCP: a lease sync that runs while SpatiumDDI is saving to the server no longer deletes reservations.** A sync, manual or periodic, now changes nothing when a save to that server overlaps it, and Sync Leases says so. Reservations deleted during a sync no longer come back ([#6657](https://github.com/spatiumnorth/spatiumddi/issues/6657)). When a save fails and cannot be undone, the message no longer sends you to a sync that would delete what is missing ([#7443](https://github.com/spatiumnorth/spatiumddi/issues/7443)).
