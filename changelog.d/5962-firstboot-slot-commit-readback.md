### Fixed

- An appliance's first boot after an upgrade now reads grubenv back before it counts the new slot as committed (#5962). `grub-set-default` exits 0 even when grubenv cannot be written, for example on an EFI partition remounted read-only, so firstboot used to log a commit grub never stored, start the image prune, and let the next reboot quietly return to the previous release. It now logs that the slot was not committed and skips the ESP mirror sync and the prune.
