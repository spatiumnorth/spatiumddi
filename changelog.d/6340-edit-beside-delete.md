### Fixed

- **An edit saved just before the same row is deleted no longer answers "Internal Server Error"** ([#6340](https://github.com/spatiumnorth/spatiumddi/issues/6340)). Address, reservation, space, block, subnet, scope and pool edits read the saved row back before the delete can remove it.
