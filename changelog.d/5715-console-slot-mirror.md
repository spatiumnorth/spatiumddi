### Fixed

- The appliance console's Slot box and the F7 slot switch now work on a RAID1 mirrored install: the console asked `lsblk` for a tree without the NAME column, got a flat list, and could not find the booted slot, showing "n/a" and "No A/B slots on this box" (#5715).
