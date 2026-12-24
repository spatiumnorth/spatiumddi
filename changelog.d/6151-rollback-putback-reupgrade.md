### Fixed

- **Putting back the pre-upgrade snapshot after a rollback no longer starts the upgrade again** ([#6151](https://github.com/spatiumnorth/spatiumddi/issues/6151)). The snapshot holds the upgrade that was scheduled when it was taken, so the older release ran it again and the next reboot left that release. A restore now drops the archive's pending upgrades, slot switches and reboots, and does not resume a rolling upgrade. The restore names what it left out; schedule it again when you want it. Pending cluster promotes, demotes and evictions are not covered.
