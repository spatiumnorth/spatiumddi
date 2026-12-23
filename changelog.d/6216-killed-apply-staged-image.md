### Fixed

- **A killed appliance upgrade no longer blocks the retry for lack of space.** A power loss, the runner's time limit or a signal left the downloaded image (about 1.9 GB) on `/var`, and a small node then refused the next attempt with "Not enough free disk space". The node now removes it when the upgrade unit ends and at every boot, and never while an upgrade is running. ([#6216](https://github.com/spatiumnorth/spatiumddi/issues/6216))
- **Stopping the slot-upgrade unit on an appliance, or its time limit, now always records the upgrade as failed.** The runner could die of the signal with no result written, and the upgrade then read as running until the supervisor gave up on it. ([#6216](https://github.com/spatiumnorth/spatiumddi/issues/6216))
