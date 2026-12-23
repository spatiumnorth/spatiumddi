### Fixed

- **A short CNAME, MX, SRV or NS target on Windows DNS now means a name in the zone** ([#6162](https://github.com/spatiumnorth/spatiumddi/issues/6162)). `host1` was published as `host1.` at the root. Run **Sync with Servers** to correct records written by an earlier version.
