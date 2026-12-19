### Fixed

- Backup to git: moving a destination's Repository URL between HTTPS and SSH no longer asks you to re-enter the other kind's stored secret (the token or the deploy key), which the save drops anyway. It asks instead for the new kind's secret that was never stored, so Save is not offered for a change the API would refuse.
