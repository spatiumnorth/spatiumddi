### Fixed

- Backup destinations: replacing an SCP or git destination's `known_hosts` is no longer called "a change to a less protected transport" (dialog, API 422 and admin guide); it now says the trusted host keys changed, which is true even when the edit turns host-key checking on. The credential is still asked for again (#5829).
