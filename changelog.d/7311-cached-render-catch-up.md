### Fixed

- A DNS server started from an older copy of its config now catches up: after an appliance's DNS engine was switched back in Fleet (or a state directory was rolled back or restored), deleted records were still answered, changed ones had their old value and new ones were missing ([#7311](https://github.com/spatiumnorth/spatiumddi/issues/7311)).
