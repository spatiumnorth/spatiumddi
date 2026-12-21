### Fixed

- On an appliance installed with /var on its own disk, the first boot of slot B (the first slot upgrade) no longer grows the new root partition over all the free space on the OS disk; the image now disables growroot, so the two slots keep the size the installer gave them (#5714).
