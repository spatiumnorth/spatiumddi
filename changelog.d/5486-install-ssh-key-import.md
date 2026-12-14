### Fixed

- Appliance: the install-time admin SSH key now reaches Settings, where it can be seen and removed. The host runner leaves the captured key group-readable for the supervisor, the supervisor acknowledges the import with a marker the runner consumes (it cannot delete the root-owned file itself), so a key removed in Settings is not imported again; unreadable-file and acknowledgement failures are logged, and the import's audit entry shows the key fingerprint.
