### Fixed

- **Appliance ISO: powering off or rebooting from the rescue shell no longer waits 95 seconds ([#6398](https://github.com/spatiumnorth/spatiumddi/issues/6398)).** The machine sat on a stop job for the rescue banner until its 90 second timeout ran out; the shell now ends at once.
