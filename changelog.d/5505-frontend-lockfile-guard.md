### Fixed

- `frontend/package-lock.json` was out of step with `package.json` since the npm refresh in #5448 (`npm ci` on node 22 failed with `Missing: picomatch@4.0.7`), and CI's lockfile guard stayed green because it ran under npm 11, which tolerates that skew; the lock is repaired and the guard now runs under npm 10 (#5505)
