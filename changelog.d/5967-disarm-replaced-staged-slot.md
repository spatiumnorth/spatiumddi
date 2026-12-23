### Fixed

- **Appliance: replacing a staged OS upgrade disarms the one-time boot of the old image first** ([#5967](https://github.com/spatiumnorth/spatiumddi/issues/5967)) — scheduling a new image while one was staged left grub set to boot the slot being overwritten, so a restart during the download booted the superseded image and one during the write a half-written slot. The apply now clears it before it downloads anything, on both ESPs of a mirrored install, and arms it again only once the new image is written and verified.
