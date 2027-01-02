### Fixed

- The appliance no longer waits about 90 seconds when it restarts out of the installer ISO. A "remove the live-medium and press ENTER" prompt was going to the serial console, where someone at the screen never saw it. The installer's last screen now says that OK restarts the machine at once, and to remove the media ([#6105](https://github.com/spatiumnorth/spatiumddi/issues/6105)).
