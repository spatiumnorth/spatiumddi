### Fixed

- An OS upgrade applied after "Set as default" onto the other slot (not yet rebooted) now first puts grub's default back on the running slot. Before, the slot being overwritten was the default while the image was written, a failed download left the node set to boot the old release, and the new release got no trial boot with automatic revert (#5721).
