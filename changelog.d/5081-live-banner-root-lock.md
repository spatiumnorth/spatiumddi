### Fixed

- Appliance: the live installer's login banner and root password were carried into the installed system, and root's live hash stayed in the slot's own `/etc`. The installer now leaves the banner behind, restores the image's own login banner, and locks root before the `/etc` baseline is snapshotted; a host patch cleans up installs that already exist.
