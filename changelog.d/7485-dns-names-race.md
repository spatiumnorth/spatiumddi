### Fixed

- **DNS: an access list or TSIG key can no longer be renamed or deleted in the same moment as something starts to use it** (#7485). Both saves used to be accepted: the zone, view or group options were left with a name that nothing defines and refused their clients, and two access lists could start to name each other, after which the server group took no further change. The second save now waits for the first and is refused, as it is a moment later. This also covers moving a zone to another group and restoring one from the Trash.
