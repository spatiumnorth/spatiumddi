### Fixed

- **Appliance: a trial boot whose commit cannot be stored is now shown on Fleet** ([#5973](https://github.com/spatiumnorth/spatiumddi/issues/5973)) — when grubenv refused the write after the new release's database migrations had run, only the first-boot log said so, and the next reboot returned to a release that might not start on that database. The node is now flagged "Control plane not converged", with what to do before rebooting, and approving the trial once the write works clears it.
