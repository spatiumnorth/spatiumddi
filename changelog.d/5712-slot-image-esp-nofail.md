### Fixed

- A mirrored appliance that has had a slot upgrade boots from its second disk again when the first is gone. The slot image's `/etc/fstab` lacked the `nofail` the installer puts on the `/boot/efi` line, so after an upgrade every start without the first disk waited 90 seconds and then entered emergency mode, sometimes for good. An appliance gets the fix with the next image it upgrades to; nothing on disk needs repairing (#5712).
