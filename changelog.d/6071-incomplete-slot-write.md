### Fixed

- **An appliance upgrade slot whose image write was cut short is no longer offered as a good slot** (#6071). The node records on the boot partition that a slot is being written and clears it only once the image is written and verified. Until then the slot reads "incomplete write" in Fleet and on the console, and Set as default, Boot once, Approve trial, rollback and the automatic fallback refuse it before any image is copied from it. A slot written by an older release has no record and stays usable.
