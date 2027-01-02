### Fixed

- **BGP Looking Glass no longer calls a prefix with no path left "VALID"** (#6206). Route detail gives no RPKI verdict and no "Single path" line when no path is announced, judges only the announced paths, and lists the withdrawn ones when it is opened from a list that shows withdrawn routes.
