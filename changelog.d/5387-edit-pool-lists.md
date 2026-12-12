### Fixed

- DNS: Edit pool no longer puts back another client's change to a member's serving scope CIDRs or to the pool's expected status codes. The Save re-reads the pool and applies only the entries you added or removed onto what is stored now, and says so when the pool or the member is gone.
