### Fixed

- **Global search finds the row you may read, however many others match.** With a read grant on one subnet, block, space or site, the search read the first 100 matches of a type and then dropped the ones you may not read, so your own row could be missing and the answer was "No results". The grant, and an API token's binding, are now part of the search itself, and `total` and `total_capped` count only rows you may read. ([#6497](https://github.com/spatiumnorth/spatiumddi/issues/6497))
