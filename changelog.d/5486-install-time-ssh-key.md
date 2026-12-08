### Fixed

- The SSH key chosen at install time is no longer dropped the first time the appliance SSH settings are saved: the host hands the install-time keys to the control plane, which adds them to the SSH settings once (audited), and a key later removed from the settings stays removed.
