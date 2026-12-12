### Fixed

- The Looking Glass route re-resolve sweep no longer loads every active route into memory at once: it walks them in bounded keyset batches and commits per batch, so a full-table peer (600k+ routes) no longer OOM-kills the shared worker container every five minutes. ([#5426](https://github.com/spatiumnorth/spatiumddi/issues/5426))
