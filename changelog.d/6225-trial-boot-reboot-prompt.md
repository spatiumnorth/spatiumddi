### Fixed

- **An appliance that has booted the new version but not committed it yet no longer asks to be rebooted to finish the upgrade.** Fleet said "Upgrade staged - reboot to finish" and offered **Reboot to boot new slot**, and that reboot went back to the old version. It now says the new slot is booted and not committed, and **Reboot host** says which slot the node would come back on. The console's Slot box shows the trial instead of "reboot to activate". ([#6225](https://github.com/spatiumnorth/spatiumddi/issues/6225))
